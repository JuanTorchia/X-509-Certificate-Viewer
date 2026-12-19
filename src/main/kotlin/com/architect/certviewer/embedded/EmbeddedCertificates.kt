package com.architect.certviewer.embedded

import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64

/** Certificates found at one place in a document: a PEM block or a base64 value. [end] is exclusive. */
data class EmbeddedSpan(val start: Int, val end: Int, val certificates: List<X509Certificate>)

/**
 * Certificates embedded in text: PEM blocks (also in strings with escaped `\n`), base64 values of Kubernetes Secret,
 * Helm, kubeconfig and Traefik acme.json certificate keys, SAML/XML-DSig `X509Certificate` elements and JWKS `x5c`
 * entries. Only values that decode to an X.509 certificate count; private keys are never decoded.
 */
object EmbeddedCertificates {
    const val MAX_TEXT_CHARS = 5 * 1024 * 1024
    const val MAX_SPANS = 100
    private const val MIN_BASE64_CHARS = 200

    private val PEM_CERTIFICATE = Regex("-----BEGIN (?:X509 )?CERTIFICATE-----([\\s\\S]{0,1000000}?)-----END (?:X509 )?CERTIFICATE-----")
    // Never tls.key, client-key-data or acme.json "key".
    private val CERTIFICATE_VALUE = Regex("([\"']?)(?:tls\\.crt|ca\\.crt|caBundle|certificate-authority-data|client-certificate-data|certificate)\\1\\s*:\\s*[\"']?([A-Za-z0-9+/]{200,}={0,2})")
    private val CERTIFICATE_KEY = Regex("tls\\.crt|ca\\.crt|caBundle|certificate")
    private val XML_CERTIFICATE = Regex("<(?:[A-Za-z_][\\w.-]*:)?X509Certificate>\\s*([A-Za-z0-9+/=\\s]{200,}?)\\s*</(?:[A-Za-z_][\\w.-]*:)?X509Certificate>")
    private val X5C = Regex("\"x5c\"\\s*:\\s*\\[([^\\]]*)]")
    private val X5C_ITEM = Regex("\"([A-Za-z0-9+/]{200,}={0,2})\"")

    fun find(text: CharSequence): List<EmbeddedSpan> {
        if (text.length > MAX_TEXT_CHARS) return emptyList()
        val found = mutableListOf<EmbeddedSpan>()
        fun add(start: Int, end: Int, certificates: List<X509Certificate>): Boolean {
            if (certificates.isNotEmpty()) found += EmbeddedSpan(start, end, certificates)
            return found.size < MAX_SPANS
        }
        run {
            if (text.contains("CERTIFICATE-----")) {
                for (match in PEM_CERTIFICATE.findAll(text)) {
                    if (!add(match.range.first, match.range.last + 1, pemCertificates(match.value))) return@run
                }
            }
            if (CERTIFICATE_KEY.containsMatchIn(text)) {
                for (match in CERTIFICATE_VALUE.findAll(text)) {
                    val value = match.groups[2]!!
                    if (!add(value.range.first, value.range.last + 1, base64ValueCertificates(value.value))) return@run
                }
            }
            if (text.contains("X509Certificate>")) {
                for (match in XML_CERTIFICATE.findAll(text)) {
                    val value = match.groups[1]!!
                    if (!add(value.range.first, value.range.last + 1, base64ValueCertificates(value.value))) return@run
                }
            }
            if (text.contains("\"x5c\"")) {
                for (array in X5C.findAll(text)) {
                    for (item in X5C_ITEM.findAll(array.groups[1]!!.value)) {
                        val start = array.groups[1]!!.range.first + item.groups[1]!!.range.first
                        if (!add(start, start + item.groups[1]!!.value.length, base64ValueCertificates(item.groups[1]!!.value))) return@run
                    }
                }
            }
        }
        return found.sortedBy { it.start }
    }

    /**
     * Certificates in a selection: PEM blocks (also with escaped `\n`), otherwise base64 DER or base64 of PEM text,
     * one value per paragraph or per run of base64 characters. Duplicates are dropped.
     */
    fun decode(text: String): List<X509Certificate> {
        if (text.length > MAX_TEXT_CHARS) return emptyList()
        val unescaped = text.replace(Regex("\\\\r|\\\\n|\\\\t"), "\n")
        val found = if (Regex("-----BEGIN (?:X509 )?CERTIFICATE-----").containsMatchIn(unescaped)) {
            pemCertificates(unescaped)
        } else {
            unescaped.split(Regex("\\n\\s*\\n"))
                .flatMap { paragraph -> paragraph.replace(Regex("\\s+"), "").split(Regex("[^A-Za-z0-9+/=_-]+")) }
                .filter { it.length >= MIN_BASE64_CHARS }
                .flatMap { base64ValueCertificates(it) }
        }
        return found.distinctBy { it.encoded.toList() }
    }

    /** DER directly, or PEM text that was base64-encoded (Kubernetes Secret data, kubeconfig, acme.json). */
    fun base64ValueCertificates(value: String): List<X509Certificate> {
        val bytes = decodeBase64(value) ?: return emptyList()
        certificate(bytes)?.let { return listOf(it) }
        val text = String(bytes, Charsets.UTF_8)
        return if (text.contains("-----BEGIN")) pemCertificates(text) else emptyList()
    }

    private fun pemCertificates(text: String): List<X509Certificate> =
        PEM_CERTIFICATE.findAll(text).mapNotNull { match -> decodeBase64(match.groupValues[1].replace(Regex("\\\\[rnt]"), ""))?.let(::certificate) }.toList()

    /** Only a complete DER certificate with nothing after it: base64 that merely decodes to something is not reported. */
    private fun certificate(der: ByteArray): X509Certificate? {
        if (der.size < 64 || der[0] != 0x30.toByte()) return null
        val cert = runCatching {
            CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
        }.getOrNull() ?: return null
        return cert.takeIf { it.encoded.contentEquals(der) }
    }

    private fun decodeBase64(value: String): ByteArray? {
        val base64 = value.replace(Regex("[^A-Za-z0-9+/=_-]"), "").replace('-', '+').replace('_', '/').trimEnd('=')
        if (base64.isEmpty()) return null
        return runCatching { Base64.getDecoder().decode(base64.padEnd((base64.length + 3) / 4 * 4, '=')) }.getOrNull()
    }
}
