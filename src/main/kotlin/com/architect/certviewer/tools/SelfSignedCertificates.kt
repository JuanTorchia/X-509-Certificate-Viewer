package com.architect.certviewer.tools

import com.architect.certviewer.asn1.Der
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import javax.naming.ldap.Rdn
import javax.security.auth.x500.X500Principal

enum class KeyChoice(val label: String, val signatureAlgorithm: String, val signatureOid: String) {
    RSA_2048("RSA 2048", "SHA256withRSA", "1.2.840.113549.1.1.11"),
    RSA_3072("RSA 3072", "SHA256withRSA", "1.2.840.113549.1.1.11"),
    EC_P256("EC P-256", "SHA256withECDSA", "1.2.840.10045.4.3.2"),
    EC_P384("EC P-384", "SHA384withECDSA", "1.2.840.10045.4.3.3");

    val isRsa: Boolean get() = this == RSA_2048 || this == RSA_3072

    fun generate(): KeyPair = when (this) {
        RSA_2048 -> KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        RSA_3072 -> KeyPairGenerator.getInstance("RSA").apply { initialize(3072) }.generateKeyPair()
        EC_P256 -> KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
        EC_P384 -> KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp384r1")) }.generateKeyPair()
    }

    override fun toString() = label
}

/** Builds a self-signed TLS server certificate with the JDK only: the TBS structure is DER-encoded here and signed with [Signature]. */
object SelfSignedCertificates {
    private val DNS_NAME = Regex("^(\\*\\.)?[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")
    private val UTC_TIME = DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC)
    private val GENERALIZED_TIME = DateTimeFormatter.ofPattern("yyyyMMddHHmmss'Z'").withZone(ZoneOffset.UTC)

    fun isValidDnsName(name: String): Boolean = name.length <= 253 && DNS_NAME.matches(name)

    fun create(keyPair: KeyPair, choice: KeyChoice, commonName: String, dnsNames: List<String>, validityDays: Int, now: Instant = Instant.now()): X509Certificate {
        require(dnsNames.all(::isValidDnsName)) { "Invalid DNS name" }
        val name = X500Principal("CN=${Rdn.escapeValue(commonName)}").encoded
        val algorithm = Der.sequence(*listOfNotNull(Der.oid(choice.signatureOid), Der.tlv(Der.NULL, ByteArray(0)).takeIf { choice.isRsa }).toTypedArray())
        val spki = keyPair.public.encoded
        val notBefore = now.minus(Duration.ofMinutes(5))

        val tbs = Der.sequence(
            Der.explicit(0, Der.integer(BigInteger.TWO)),
            Der.integer(serialNumber()),
            algorithm,
            name,
            Der.sequence(time(notBefore), time(now.plus(Duration.ofDays(validityDays.toLong())))),
            name,
            spki,
            Der.explicit(3, Der.sequence(*extensions(choice, dnsNames, spki).toTypedArray())),
        )
        val signature = Signature.getInstance(choice.signatureAlgorithm).run {
            initSign(keyPair.private)
            update(tbs)
            sign()
        }
        val der = Der.sequence(tbs, algorithm, Der.bitString(signature))
        return CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(der)) as X509Certificate
    }

    /** PKCS#12 holding the private key and certificate, protected by [password]. */
    fun pkcs12(keyPair: KeyPair, certificate: X509Certificate, alias: String, password: CharArray): ByteArray {
        val store = KeyStore.getInstance("PKCS12")
        store.load(null, null)
        store.setKeyEntry(alias, keyPair.private, password, arrayOf(certificate))
        return java.io.ByteArrayOutputStream().also { store.store(it, password) }.toByteArray()
    }

    private fun extensions(choice: KeyChoice, dnsNames: List<String>, spki: ByteArray): List<ByteArray> {
        // digitalSignature (bit 0), plus keyEncipherment (bit 2) for RSA key transport.
        val keyUsage = if (choice.isRsa) Der.bitString(byteArrayOf(0xA0.toByte()), unusedBits = 5) else Der.bitString(byteArrayOf(0x80.toByte()), unusedBits = 7)
        val subjectPublicKey = Der.parse(spki).children()[1].content.drop(1).toByteArray()
        return listOfNotNull(
            extension("2.5.29.19", critical = true, Der.sequence()),
            extension("2.5.29.15", critical = true, keyUsage),
            extension("2.5.29.37", critical = false, Der.sequence(Der.oid("1.3.6.1.5.5.7.3.1"))),
            dnsNames.takeIf { it.isNotEmpty() }?.let { names ->
                extension("2.5.29.17", critical = false, Der.sequence(*names.map { Der.tlv(Der.CONTEXT or 2, it.toByteArray(Charsets.US_ASCII)) }.toTypedArray()))
            },
            extension("2.5.29.14", critical = false, Der.octetString(MessageDigest.getInstance("SHA-1").digest(subjectPublicKey))),
        )
    }

    private fun extension(oid: String, critical: Boolean, value: ByteArray): ByteArray =
        Der.sequence(*listOfNotNull(Der.oid(oid), Der.tlv(Der.BOOLEAN, byteArrayOf(0xFF.toByte())).takeIf { critical }, Der.octetString(value)).toTypedArray())

    // RFC 5280: UTCTime through 2049, GeneralizedTime from 2050.
    private fun time(instant: Instant): ByteArray =
        if (instant.atZone(ZoneOffset.UTC).year < 2050) Der.tlv(Der.UTC_TIME, UTC_TIME.format(instant).toByteArray()) else Der.tlv(Der.GENERALIZED_TIME, GENERALIZED_TIME.format(instant).toByteArray())

    private fun serialNumber(): BigInteger {
        val bytes = ByteArray(16).also(SecureRandom()::nextBytes)
        bytes[0] = (bytes[0].toInt() and 0x7F or 0x01).toByte()
        return BigInteger(bytes)
    }
}
