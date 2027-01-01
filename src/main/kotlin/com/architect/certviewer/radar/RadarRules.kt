package com.architect.certviewer.radar

import com.architect.certviewer.bundle.BundleFindingCode
import com.architect.certviewer.bundle.PemBundleReview
import com.architect.certviewer.model.ChromeP256
import com.architect.certviewer.model.PublicKeys
import com.architect.certviewer.model.PublicTlsLifetimes
import com.architect.certviewer.model.Validity
import java.security.cert.X509Certificate
import java.security.interfaces.DSAPublicKey
import java.security.interfaces.ECPublicKey
import java.security.interfaces.RSAPublicKey
import java.time.Duration
import java.time.Instant

enum class RadarSeverity { ERROR, WARNING, INFO }

enum class RadarKind(val severity: RadarSeverity, val title: String) {
    EXPIRED(RadarSeverity.ERROR, "Expired"),
    EXPIRING(RadarSeverity.WARNING, "Expiring soon"),
    WEAK_KEY(RadarSeverity.WARNING, "Weak key"),
    CHAIN_ORDER(RadarSeverity.WARNING, "Chain out of order"),
    SELF_SIGNED(RadarSeverity.INFO, "Self-signed"),
    LOCKED_KEYSTORE(RadarSeverity.INFO, "Keystore not scanned"),
    LIFETIME_LIMIT(RadarSeverity.ERROR, "SC-081 lifetime"),
    AUTOMATION(RadarSeverity.WARNING, "Renewal automation"),
    REVOKED(RadarSeverity.ERROR, "Revoked"),
    REVOCATION_UNKNOWN(RadarSeverity.WARNING, "Revocation unknown"),
    REVOCATION_EXEMPT(RadarSeverity.INFO, "Revocation not published"),
    CLIENT_AUTH_NOTICE(RadarSeverity.INFO, "clientAuth in public TLS"),
    CLIENT_AUTH_NOT_ALLOWED(RadarSeverity.WARNING, "clientAuth in public TLS"),
    REVOCATION_GOOD(RadarSeverity.INFO, "Revocation good"),
    P256_CA(RadarSeverity.WARNING, ChromeP256.STATUS),
    P256_CA_REJECTED(RadarSeverity.ERROR, ChromeP256.STATUS),
}

/** One problem in one file. [certificate] is the certificate's label, empty for file-level findings. */
data class RadarIssue(val kind: RadarKind, val certificate: String, val message: String, val notAfter: Instant? = null)

/** The Radar checks, on already-parsed content. Offline: nothing is fetched; only the P-256 CA check looks at the JDK public roots. */
object RadarRules {
    const val MIN_RSA_BITS = 2048
    const val MIN_EC_BITS = 256
    const val MIN_DSA_BITS = 2048

    private const val SERVER_AUTH = "1.3.6.1.5.5.7.3.1"
    private const val CLIENT_AUTH = "1.3.6.1.5.5.7.3.2"
    // Chrome Root Program Policy 1.8 §1.3.2: subscriber certificates issued on or after this date must assert only id-kp-serverAuth.
    val CHROME_SERVER_AUTH_ONLY: Instant = Instant.parse("2027-03-15T00:00:00Z")

    fun analyze(
        certificates: List<X509Certificate>,
        pemText: String?,
        now: Instant,
        expiringDays: Int,
        clientAuthNotice: Boolean = true,
        anchors: List<X509Certificate> = ChromeP256.bundledRoots,
    ): List<RadarIssue> {
        val issues = mutableListOf<RadarIssue>()
        for (cert in certificates.distinctBy { it.serialNumber to it.issuerX500Principal }) {
            val label = Validity.label(cert)
            val notAfter = cert.notAfter.toInstant()
            val daysLeft = Duration.between(now, notAfter).toDays()
            when {
                notAfter < now ->
                    issues += RadarIssue(RadarKind.EXPIRED, label, "Expired on ${Validity.date(notAfter)} (${-daysLeft} days ago)", notAfter)
                daysLeft <= Validity.expiringThreshold(cert, expiringDays) ->
                    issues += RadarIssue(RadarKind.EXPIRING, label, "Expires on ${Validity.date(notAfter)} (in $daysLeft days)", notAfter)
            }
            weakKey(cert)?.let { issues += RadarIssue(RadarKind.WEAK_KEY, label, it, notAfter) }
            val lifetime = PublicTlsLifetimes.analyze(cert)
            if (lifetime.publicWebPki && !lifetime.compliant) {
                issues += RadarIssue(
                    RadarKind.LIFETIME_LIMIT,
                    label,
                    "${lifetime.validityDays}-day public TLS certificate exceeds the ${lifetime.maximumDays}-day SC-081 maximum",
                    notAfter,
                )
            } else if (lifetime.publicWebPki && lifetime.nextReduction?.let { lifetime.validityDays > it.maximumDays } == true) {
                val reduction = requireNotNull(lifetime.nextReduction)
                issues += RadarIssue(
                    RadarKind.AUTOMATION,
                    label,
                    "${lifetime.validityDays}-day lifetime will exceed the ${reduction.maximumDays}-day public TLS maximum from ${Validity.date(reduction.effective)}; automate renewal",
                    notAfter,
                )
            }
            if (clientAuthNotice && lifetime.publicWebPki) clientAuth(cert)?.let { issues += RadarIssue(it.first, label, it.second, notAfter) }
            // A root CA is self-signed by design; only an end-entity certificate signing itself is worth a look.
            if (cert.basicConstraints < 0 && isSelfSigned(cert)) {
                issues += RadarIssue(RadarKind.SELF_SIGNED, label, "Self-signed end-entity certificate: clients will not trust it without pinning", notAfter)
            }
        }
        for (dependency in ChromeP256.dependencies(certificates, anchors)) {
            val cert = certificates[dependency.index]
            val kind = if (ChromeP256.enforced(dependency, now)) RadarKind.P256_CA_REJECTED else RadarKind.P256_CA
            issues += RadarIssue(kind, Validity.label(cert), ChromeP256.message(dependency, now), cert.notAfter.toInstant())
        }
        if (pemText != null && certificates.size > 1) {
            PemBundleReview.review(pemText).findings.filter { it.code == BundleFindingCode.CHAIN_ORDER }.forEach {
                issues += RadarIssue(RadarKind.CHAIN_ORDER, "", it.message)
            }
        }
        return issues
    }

    private fun clientAuth(cert: X509Certificate): Pair<RadarKind, String>? {
        val eku = runCatching { cert.extendedKeyUsage.orEmpty() }.getOrDefault(emptyList())
        if (SERVER_AUTH !in eku || CLIENT_AUTH !in eku) return null
        return if (cert.notBefore.toInstant() >= CHROME_SERVER_AUTH_ONLY) {
            RadarKind.CLIENT_AUTH_NOT_ALLOWED to "Public TLS certificate asserts clientAuth; Chrome requires serverAuth-only certificates issued from 2027-03-15 (Chrome Root Program Policy 1.8 §1.3.2)"
        } else {
            RadarKind.CLIENT_AUTH_NOTICE to "Public TLS certificate also asserts clientAuth; Chrome requires serverAuth-only certificates issued from 2027-03-15 (Chrome Root Program Policy 1.8 §1.3.2), so renewals will drop clientAuth: use a private CA for mTLS client certificates"
        }
    }

    fun weakKey(cert: X509Certificate): String? {
        val key = cert.publicKey
        val bits = PublicKeys.bits(key) ?: return null
        val minimum = when {
            key is RSAPublicKey -> MIN_RSA_BITS
            key is ECPublicKey || key.algorithm == "EC" -> MIN_EC_BITS
            key is DSAPublicKey -> MIN_DSA_BITS
            else -> return null
        }
        return if (bits < minimum) "${PublicKeys.describe(key)} is below the $minimum-bit minimum" else null
    }

    private fun isSelfSigned(cert: X509Certificate): Boolean =
        cert.subjectX500Principal == cert.issuerX500Principal && runCatching { cert.verify(cert.publicKey) }.isSuccess
}
