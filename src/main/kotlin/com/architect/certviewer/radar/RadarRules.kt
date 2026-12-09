package com.architect.certviewer.radar

import com.architect.certviewer.bundle.BundleFindingCode
import com.architect.certviewer.bundle.PemBundleReview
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
    REVOCATION_GOOD(RadarSeverity.INFO, "Revocation good"),
}

/** One problem in one file. [certificate] is the certificate's label, empty for file-level findings. */
data class RadarIssue(val kind: RadarKind, val certificate: String, val message: String, val notAfter: Instant? = null)

/** The Radar checks, on already-parsed content. Offline: nothing is fetched or validated against a trust store. */
object RadarRules {
    const val MIN_RSA_BITS = 2048
    const val MIN_EC_BITS = 256
    const val MIN_DSA_BITS = 2048

    fun analyze(certificates: List<X509Certificate>, pemText: String?, now: Instant, expiringDays: Int): List<RadarIssue> {
        val issues = mutableListOf<RadarIssue>()
        for (cert in certificates.distinctBy { it.serialNumber to it.issuerX500Principal }) {
            val label = Validity.label(cert)
            val notAfter = cert.notAfter.toInstant()
            val daysLeft = Duration.between(now, notAfter).toDays()
            when {
                notAfter < now ->
                    issues += RadarIssue(RadarKind.EXPIRED, label, "Expired on ${Validity.date(notAfter)} (${-daysLeft} days ago)", notAfter)
                daysLeft <= expiringDays ->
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
            // A root CA is self-signed by design; only an end-entity certificate signing itself is worth a look.
            if (cert.basicConstraints < 0 && isSelfSigned(cert)) {
                issues += RadarIssue(RadarKind.SELF_SIGNED, label, "Self-signed end-entity certificate: clients will not trust it without pinning", notAfter)
            }
        }
        if (pemText != null && certificates.size > 1) {
            PemBundleReview.review(pemText).findings.filter { it.code == BundleFindingCode.CHAIN_ORDER }.forEach {
                issues += RadarIssue(RadarKind.CHAIN_ORDER, "", it.message)
            }
        }
        return issues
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
