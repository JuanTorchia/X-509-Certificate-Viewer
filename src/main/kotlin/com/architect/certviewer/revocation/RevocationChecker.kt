package com.architect.certviewer.revocation

import com.architect.certviewer.model.PublicTlsLifetimes
import org.bouncycastle.asn1.x509.AccessDescription
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Primitive
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.AuthorityInformationAccess
import org.bouncycastle.asn1.x509.CRLDistPoint
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder
import org.bouncycastle.cert.ocsp.BasicOCSPResp
import org.bouncycastle.cert.ocsp.CertificateID
import org.bouncycastle.cert.ocsp.OCSPReqBuilder
import org.bouncycastle.cert.ocsp.OCSPResp
import org.bouncycastle.cert.ocsp.OCSPRespBuilder
import org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import java.io.ByteArrayInputStream
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.concurrent.ConcurrentHashMap

enum class RevocationStatus { GOOD, REVOKED, UNKNOWN }
enum class RevocationMethod { OCSP, CRL, NONE }
data class RevocationResult(val status: RevocationStatus, val method: RevocationMethod, val detail: String, val checkedAt: Instant = Instant.now(), val source: String? = null)

/** Explicit network revocation checks. OCSP is preferred; the CRL is used when AIA has no OCSP URL or OCSP does not answer. */
object RevocationChecker {
    private data class Cached(val expires: Instant, val result: RevocationResult)
    private val cache = ConcurrentHashMap<String, Cached>()
    // Over plain HTTP the default client asks to upgrade to HTTP/2, and GoDaddy answers that with 404.
    private val client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).connectTimeout(Duration.ofSeconds(7)).followRedirects(HttpClient.Redirect.NORMAL).build()
    private val SHA256_CERT_ID = AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256, DERNull.INSTANCE)
    private const val MAX_RESPONSE_BYTES = 10 * 1024 * 1024
    const val SHORT_LIVED_EXEMPT = "Short-lived certificate: the CA/Browser Forum Baseline Requirements exempt it from OCSP and CRL publication; it expires before a revocation would matter."

    fun checkChain(certificates: List<X509Certificate>): List<RevocationResult> = certificates.mapIndexed { index, certificate ->
        if (certificate.subjectX500Principal == certificate.issuerX500Principal) {
            result(RevocationStatus.UNKNOWN, RevocationMethod.NONE, "Self-signed root: no issuer revocation check is applicable.")
        } else {
            val issuer = certificates.getOrNull(index + 1)
                ?.takeIf { it.subjectX500Principal == certificate.issuerX500Principal }
                ?: certificates.firstOrNull { it.subjectX500Principal == certificate.issuerX500Principal }
            if (issuer == null) result(RevocationStatus.UNKNOWN, RevocationMethod.NONE, "Issuer certificate is required to authenticate an OCSP response or CRL.")
            else check(certificate, issuer)
        }
    }

    fun check(certificate: X509Certificate, issuer: X509Certificate): RevocationResult {
        val key = certificate.encoded.sha256()
        cache[key]?.takeIf { it.expires > Instant.now() }?.let { return it.result.copy(detail = "${it.result.detail} (cached)") }
        val ocsp = ocspUrls(certificate).firstOrNull()
        val crl = crlUrls(certificate).firstOrNull()
        val checked = checkSources(certificate, issuer, ocsp, crl)
        cache[key] = Cached(Instant.now().plusSeconds(if (checked.status == RevocationStatus.UNKNOWN) 120 else 900), checked)
        if (cache.size > 256) cache.entries.minByOrNull { it.value.expires }?.let { cache.remove(it.key) }
        return checked
    }

    private fun checkSources(certificate: X509Certificate, issuer: X509Certificate, ocsp: String?, crl: String?): RevocationResult {
        if (ocsp != null) {
            val viaOcsp = attempt(RevocationMethod.OCSP, ocsp) { checkOcsp(certificate, issuer, ocsp) }
            if (viaOcsp.status != RevocationStatus.UNKNOWN || crl == null) return viaOcsp
            // Responders go away (Let's Encrypt ended OCSP in 2025) or time out: the CRL still answers.
            val viaCrl = attempt(RevocationMethod.CRL, crl) { checkCrl(certificate, issuer, crl) }
            return viaCrl.copy(detail = "OCSP unavailable (${viaOcsp.detail}); CRL fallback: ${viaCrl.detail}")
        }
        if (crl != null) return attempt(RevocationMethod.CRL, crl) { checkCrl(certificate, issuer, crl) }
        return result(
            RevocationStatus.UNKNOWN,
            RevocationMethod.NONE,
            if (PublicTlsLifetimes.isShortLivedSubscriber(certificate)) SHORT_LIVED_EXEMPT
            else "Certificate has neither an OCSP AIA URL nor an HTTP(S) CRL distribution point.",
        )
    }

    private fun attempt(method: RevocationMethod, url: String, check: () -> RevocationResult): RevocationResult =
        runCatching(check).getOrElse { error -> result(RevocationStatus.UNKNOWN, method, error.message ?: error.javaClass.simpleName, url) }

    /** The responder answered without a status for the certificate, so another request may still get one. */
    private class RequestRejected(message: String) : IllegalStateException(message)

    /**
     * The CertID hash only identifies the issuer; the response signature authenticates the answer. Most public
     * responders index certificates by SHA-1 and reject SHA-256 (RFC 9919), which is kept for those that dropped SHA-1.
     */
    private fun checkOcsp(certificate: X509Certificate, issuer: X509Certificate, url: String): RevocationResult = try {
        requestOcsp(certificate, issuer, url, CertificateID.HASH_SHA1)
    } catch (rejection: RequestRejected) {
        try {
            requestOcsp(certificate, issuer, url, SHA256_CERT_ID)
        } catch (_: RequestRejected) {
            throw rejection
        }
    }

    private fun requestOcsp(certificate: X509Certificate, issuer: X509Certificate, url: String, hash: AlgorithmIdentifier): RevocationResult {
        val digest = JcaDigestCalculatorProviderBuilder().build().get(hash)
        val id = CertificateID(digest, JcaX509CertificateHolder(issuer), certificate.serialNumber)
        val requestBytes = OCSPReqBuilder().addRequest(id).build().encoded
        val responseBytes = request(url, "application/ocsp-request", "application/ocsp-response", requestBytes)
        val response = OCSPResp(responseBytes)
        if (response.status != OCSPRespBuilder.SUCCESSFUL) throw RequestRejected("OCSP responder returned status ${response.status}.")
        val basic = response.responseObject as? BasicOCSPResp ?: error("OCSP response is not a BasicOCSPResponse.")
        val single = basic.responses.firstOrNull { it.certID == id } ?: throw RequestRejected("OCSP response does not contain the requested certificate ID.")
        val now = Instant.now()
        require(!basic.producedAt.toInstant().isAfter(now.plusSeconds(300))) { "OCSP producedAt is in the future." }
        require(!single.thisUpdate.toInstant().isAfter(now.plusSeconds(300))) { "OCSP thisUpdate is in the future." }
        single.nextUpdate?.let { require(!it.toInstant().isBefore(now)) { "OCSP response is stale." } }

        val signer = basic.certs.firstOrNull()?.let { holder ->
            val cert = CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(holder.encoded)) as X509Certificate
            cert.verify(issuer.publicKey)
            cert.checkValidity(java.util.Date.from(now))
            require(cert.extendedKeyUsage.orEmpty().contains("1.3.6.1.5.5.7.3.9")) { "OCSP responder certificate lacks id-kp-OCSPSigning." }
            cert
        } ?: issuer
        require(basic.isSignatureValid(JcaContentVerifierProviderBuilder().build(signer.publicKey))) { "OCSP response signature is invalid." }
        return when (single.certStatus) {
            org.bouncycastle.cert.ocsp.CertificateStatus.GOOD -> result(RevocationStatus.GOOD, RevocationMethod.OCSP, "Responder reports good${single.nextUpdate?.let { "; next update ${it.toInstant()}" } ?: ""}.", url)
            is org.bouncycastle.cert.ocsp.RevokedStatus -> result(RevocationStatus.REVOKED, RevocationMethod.OCSP, "Revoked on ${(single.certStatus as org.bouncycastle.cert.ocsp.RevokedStatus).revocationTime.toInstant()}.", url)
            else -> result(RevocationStatus.UNKNOWN, RevocationMethod.OCSP, "Responder returned unknown status.", url)
        }
    }

    private fun checkCrl(certificate: X509Certificate, issuer: X509Certificate, url: String): RevocationResult {
        val bytes = request(url, null, "application/pkix-crl, application/x-pkcs7-crl", null)
        val crl = CertificateFactory.getInstance("X.509").generateCRL(ByteArrayInputStream(bytes)) as X509CRL
        crl.verify(issuer.publicKey)
        require(!crl.thisUpdate.toInstant().isAfter(Instant.now().plusSeconds(300))) { "CRL thisUpdate is in the future." }
        require(crl.nextUpdate?.toInstant()?.isBefore(Instant.now()) != true) { "CRL is stale (nextUpdate ${crl.nextUpdate.toInstant()})." }
        val entry = crl.getRevokedCertificate(certificate.serialNumber)
        return if (entry != null) result(RevocationStatus.REVOKED, RevocationMethod.CRL, "Revoked on ${entry.revocationDate.toInstant()}${entry.revocationReason?.let { " ($it)" } ?: ""}.", url)
        else result(RevocationStatus.GOOD, RevocationMethod.CRL, "Serial is not present in the issuer CRL${crl.nextUpdate?.let { "; next update ${it.toInstant()}" } ?: ""}.", url)
    }

    private fun request(urlText: String, contentType: String?, accept: String, body: ByteArray?): ByteArray {
        val uri = URI(urlText)
        require(uri.scheme in setOf("http", "https") && uri.userInfo == null) { "Revocation URL must be HTTP(S) without credentials." }
        val builder = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(7)).header("Accept", accept)
        val request = if (body == null) builder.GET().build() else builder.header("Content-Type", requireNotNull(contentType)).POST(HttpRequest.BodyPublishers.ofByteArray(body)).build()
        val response = client.send(request, HttpResponse.BodyHandlers.ofInputStream())
        if (response.statusCode() in 400..499) throw RequestRejected("Revocation endpoint returned HTTP ${response.statusCode()}.")
        require(response.statusCode() == 200) { "Revocation endpoint returned HTTP ${response.statusCode()}." }
        val bytes = response.body().use { it.readNBytes(MAX_RESPONSE_BYTES + 1) }
        require(bytes.size <= MAX_RESPONSE_BYTES) { "Revocation response exceeds 10 MiB." }
        return bytes
    }

    private fun ocspUrls(certificate: X509Certificate): List<String> = certificate.getExtensionValue(Extension.authorityInfoAccess.id)?.let { encoded ->
        val access = AuthorityInformationAccess.getInstance(ASN1Primitive.fromByteArray(ASN1OctetString.getInstance(encoded).octets))
        access.accessDescriptions.filter { it.accessMethod == AccessDescription.id_ad_ocsp }.mapNotNull { uri(it.accessLocation) }
    }.orEmpty()

    private fun crlUrls(certificate: X509Certificate): List<String> = certificate.getExtensionValue(Extension.cRLDistributionPoints.id)?.let { encoded ->
        val points = CRLDistPoint.getInstance(ASN1Primitive.fromByteArray(ASN1OctetString.getInstance(encoded).octets))
        points.distributionPoints.flatMap { point -> point.distributionPoint?.name?.let { org.bouncycastle.asn1.x509.GeneralNames.getInstance(it).names.toList() }.orEmpty() }.mapNotNull(::uri)
    }.orEmpty()

    private fun uri(name: GeneralName): String? = if (name.tagNo == GeneralName.uniformResourceIdentifier) name.name.toString().takeIf { it.startsWith("http://") || it.startsWith("https://") } else null
    private fun ByteArray.sha256(): String = java.security.MessageDigest.getInstance("SHA-256").digest(this).joinToString("") { "%02x".format(it) }
    private fun result(status: RevocationStatus, method: RevocationMethod, detail: String, source: String? = null) = RevocationResult(status, method, detail, source = source)
}
