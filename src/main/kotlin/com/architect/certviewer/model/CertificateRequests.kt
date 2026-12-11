package com.architect.certviewer.model

import com.architect.certviewer.asn1.Der
import com.architect.certviewer.asn1.DerElement
import com.architect.certviewer.asn1.Oids
import java.net.InetAddress
import java.security.PublicKey
import java.security.Signature
import javax.security.auth.x500.X500Principal

/** A PKCS#10 certificate signing request. [signatureValid] is null when the algorithm cannot be checked offline. */
class CertificateRequest(
    val subject: X500Principal,
    val publicKey: PublicKey?,
    val publicKeyAlgorithmOid: String,
    val signatureAlgorithm: String,
    val signatureValid: Boolean?,
    val subjectAlternativeNames: List<String>,
    val encoded: ByteArray,
) {
    /** The key as the JDK describes it, or its SPKI algorithm name when the runtime cannot load it (ML-DSA, SLH-DSA on Java 21). */
    val publicKeyDescription: String
        get() = publicKey?.let(PublicKeys::describe) ?: Oids.name(publicKeyAlgorithmOid) ?: publicKeyAlgorithmOid
}

object CertificateRequests {
    fun parse(der: ByteArray): CertificateRequest {
        val (info, algorithm, signature) = Der.parse(der).children().also { require(it.size == 3) { "Not a PKCS#10 request" } }
        val infoParts = info.children()
        require(infoParts.size >= 3 && infoParts[0].tag == Der.INTEGER) { "Not a PKCS#10 request" }
        val subject = X500Principal(infoParts[1].encoded)
        val spki = infoParts[2]
        val publicKey = PublicKeys.fromSpki(spki.encoded)
        val keyOid = spki.children().first().children().first().oid()
        val attributes = infoParts.getOrNull(3)?.takeIf { it.isContext(0) }?.children().orEmpty()

        val algorithmOid = algorithm.children().first().oid()
        val algorithmName = Oids.signatureAlgorithm(algorithmOid) ?: algorithmOid
        val signatureBytes = signature.content.drop(1).toByteArray()
        val valid = publicKey?.let { verify(algorithmOid, it, info.encoded, signatureBytes) }

        return CertificateRequest(subject, publicKey, keyOid, algorithmName, valid, subjectAlternativeNames(attributes), der)
    }

    private fun verify(algorithmOid: String, key: PublicKey, signed: ByteArray, signature: ByteArray): Boolean? {
        // RSASSA-PSS needs its parameters decoded first; report it as not checked rather than invalid.
        val name = Oids.signatureAlgorithm(algorithmOid)?.takeIf { it != "RSASSA-PSS" } ?: return null
        // An algorithm the runtime does not implement is not checked, rather than reported as a bad signature.
        val verifier = runCatching { Signature.getInstance(name) }.getOrNull() ?: return null
        return runCatching {
            verifier.run {
                initVerify(key)
                update(signed)
                verify(signature)
            }
        }.getOrDefault(false)
    }

    private fun subjectAlternativeNames(attributes: List<DerElement>): List<String> {
        val extensions = attributes
            .filter { it.children().firstOrNull()?.oid() == Oids.EXTENSION_REQUEST }
            .flatMap { attribute -> attribute.children()[1].children() }
            .flatMap { it.children() }
        val san = extensions.firstOrNull { it.children().first().oid() == Oids.SUBJECT_ALT_NAME } ?: return emptyList()
        val value = san.children().last()
        return Der.parse(value.content).children().mapNotNull(::generalName)
    }

    private fun generalName(name: DerElement): String? {
        if (name.tagClass != Der.CONTEXT) return null
        val content = name.content
        return when (name.tagNumber) {
            1 -> "email: ${String(content, Charsets.US_ASCII)}"
            2 -> "DNS: ${String(content, Charsets.US_ASCII)}"
            4 -> "DirName: ${runCatching { X500Principal(name.children().first().encoded).name }.getOrDefault("?")}"
            6 -> "URI: ${String(content, Charsets.US_ASCII)}"
            7 -> "IP: ${runCatching { InetAddress.getByAddress(content).hostAddress }.getOrDefault("?")}"
            else -> null
        }
    }
}
