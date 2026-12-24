package com.architect.certviewer.model

import com.architect.certviewer.X509ParserService
import com.architect.certviewer.asn1.Der
import org.bouncycastle.jce.provider.BouncyCastleProvider
import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.util.Base64

/** What a certificate-like file (not a keystore) contains. */
sealed interface CertificateDocument {
    data class Certificates(val certificates: List<X509Certificate>) : CertificateDocument
    class Requests(val requests: List<CertificateRequest>) : CertificateDocument
    class RevocationLists(val crls: List<X509CRL>) : CertificateDocument
}

/**
 * Reads certificates (PEM, DER, PKCS#7), PKCS#10 requests and CRLs from file bytes, whatever the extension.
 * Offline and read-only; private key blocks are ignored.
 */
object CertificateDocuments {
    private val PEM_BLOCK = Regex("-----BEGIN ([A-Z0-9 #]+)-----(.*?)-----END \\1-----", RegexOption.DOT_MATCHES_ALL)
    private const val TRUSTED_CERTIFICATE_TYPE = "TRUSTED CERTIFICATE"
    private val CERTIFICATE_TYPES = setOf("CERTIFICATE", "X509 CERTIFICATE", TRUSTED_CERTIFICATE_TYPE)
    private val PKCS7_TYPES = setOf("PKCS7", "CMS", "PKCS #7 SIGNED DATA", "CERTIFICATE CHAIN")
    private val REQUEST_TYPES = setOf("CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST")
    private val UTF16_BOMS = setOf(0xFFFE, 0xFEFF)
    private const val CRL_TYPE = "X509 CRL"
    private val RECOGNISED_TYPES = CERTIFICATE_TYPES + PKCS7_TYPES + REQUEST_TYPES + CRL_TYPE

    /** Cheap check for content sniffing: a PEM header for something this viewer shows. */
    fun hasRecognisedPemBlock(text: CharSequence): Boolean =
        RECOGNISED_TYPES.any { text.contains("-----BEGIN $it-----") }

    /** Text of a PEM file: UTF-16 when it starts with that BOM (`>` in Windows PowerShell 5.1), UTF-8 otherwise. */
    fun decodePemText(content: ByteArray): String {
        val isUtf16 = content.size >= 2 && (content[0].toInt() and 0xFF shl 8 or (content[1].toInt() and 0xFF)) in UTF16_BOMS
        return String(content, if (isUtf16) Charsets.UTF_16 else Charsets.UTF_8)
    }

    fun parse(content: ByteArray, maxBytes: Int = X509ParserService.MAX_CERTIFICATE_BYTES): CertificateDocument? {
        if (content.size > maxBytes) return null
        return if (content.firstOrNull() == 0x30.toByte()) parseDer(content) else parsePem(decodePemText(content))
    }

    private fun parseDer(der: ByteArray): CertificateDocument? {
        val factory = CertificateFactory.getInstance("X.509")
        certificates(factory, der).takeIf { it.isNotEmpty() }?.let { return CertificateDocument.Certificates(it) }
        runCatching { factory.generateCRL(ByteArrayInputStream(der)) as X509CRL }.getOrNull()
            ?.let { return CertificateDocument.RevocationLists(listOf(it)) }
        return runCatching { CertificateRequests.parse(der) }.getOrNull()?.let { CertificateDocument.Requests(listOf(it)) }
    }

    private fun parsePem(text: String): CertificateDocument? {
        val factory = CertificateFactory.getInstance("X.509")
        val blocks = PEM_BLOCK.findAll(text).map { it.groupValues[1] to it.groupValues[2] }.toList()
        fun decoded(types: Set<String>) = blocks.filter { it.first in types }.mapNotNull { (type, body) ->
            runCatching {
                val der = Base64.getMimeDecoder().decode(body.trim())
                if (type == TRUSTED_CERTIFICATE_TYPE) withoutTrustSettings(der) else der
            }.getOrNull()
        }

        val certificates = decoded(CERTIFICATE_TYPES + PKCS7_TYPES).flatMap { certificates(factory, it) }
        if (certificates.isNotEmpty()) return CertificateDocument.Certificates(certificates)
        val requests = decoded(REQUEST_TYPES).mapNotNull { runCatching { CertificateRequests.parse(it) }.getOrNull() }
        if (requests.isNotEmpty()) return CertificateDocument.Requests(requests)
        val crls = decoded(setOf(CRL_TYPE)).mapNotNull { runCatching { factory.generateCRL(ByteArrayInputStream(it)) as X509CRL }.getOrNull() }
        if (crls.isNotEmpty()) return CertificateDocument.RevocationLists(crls)
        return null
    }

    /** OpenSSL's TRUSTED CERTIFICATE (`openssl x509 -addtrust`, RHEL's ca-bundle.trust.crt) appends its trust settings after the certificate. */
    private fun withoutTrustSettings(der: ByteArray): ByteArray = Der.readAll(der, 0, der.size).first().encoded

    // generateCertificates reads a single certificate, a sequence of them, or a PKCS#7 SignedData bundle.
    private fun certificates(factory: CertificateFactory, der: ByteArray): List<X509Certificate> =
        parseCertificates(factory, der)
            // CertificateFactory is not documented as thread-safe. Create the rare
            // fallback locally instead of sharing one across IDE background tasks.
            .ifEmpty { parseCertificates(CertificateFactory.getInstance("X.509", BouncyCastleProvider()), der) }
            .let { if (it.size > 1) leafFirst(it) else it }

    private fun parseCertificates(factory: CertificateFactory, der: ByteArray): List<X509Certificate> =
        runCatching { factory.generateCertificates(ByteArrayInputStream(der)).filterIsInstance<X509Certificate>() }
            .getOrDefault(emptyList())

    /** PKCS#7 holds an unordered SET; show it leaf → root when the names form a single path. */
    private fun leafFirst(certificates: List<X509Certificate>): List<X509Certificate> {
        fun issuerOf(cert: X509Certificate) = certificates.firstOrNull { it !== cert && it.subjectX500Principal == cert.issuerX500Principal }
        val issuers = certificates.mapNotNull(::issuerOf).toSet()
        val leaf = certificates.filter { it !in issuers }.singleOrNull() ?: return certificates
        val path = generateSequence(leaf) { cert -> issuerOf(cert)?.takeIf { cert.subjectX500Principal != cert.issuerX500Principal } }
            .take(certificates.size)
            .toList()
        return if (path.toSet().size == certificates.size) path else certificates
    }
}
