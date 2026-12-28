package com.architect.certviewer.tools

import com.architect.certviewer.asn1.Der
import java.io.ByteArrayInputStream
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.PublicKey
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.net.Inet6Address
import java.net.InetAddress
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

    /** A mistyped IPv4 address such as 10.0.0.256 is not accepted as a DNS name. */
    fun isValidDnsName(name: String): Boolean = name.length <= 253 && DNS_NAME.matches(name) && !IPV4.matches(name)

    sealed interface GeneralName {
        val value: String
        data class Dns(override val value: String) : GeneralName
        data class Ip(override val value: String, val bytes: ByteArray) : GeneralName
    }

    fun parseGeneralNames(text: String): List<GeneralName> = text.split(',', ' ', '\n', ';')
        .map(String::trim)
        .filter(String::isNotEmpty)
        .distinctBy(String::lowercase)
        .map(::parseGeneralName)

    fun parseGeneralName(value: String): GeneralName = when {
        IPV4.matches(value) && value.split('.').all { it.toIntOrNull() in 0..255 } -> GeneralName.Ip(value, value.split('.').map(String::toInt).map(Int::toByte).toByteArray())
        value.contains(':') -> {
            val address = runCatching { InetAddress.getByName(value) }.getOrNull()
            require(address is Inet6Address && !value.contains('%')) { "Invalid IP address: $value" }
            GeneralName.Ip(value, address.address)
        }
        else -> {
            require(isValidDnsName(value)) { "Invalid DNS name: $value" }
            GeneralName.Dns(value.lowercase())
        }
    }

    fun subjectAltName(names: List<GeneralName>): ByteArray = extension("2.5.29.17", critical = false, Der.sequence(*names.map {
        when (it) {
            is GeneralName.Dns -> Der.tlv(Der.CONTEXT or 2, it.value.toByteArray(Charsets.US_ASCII))
            is GeneralName.Ip -> Der.tlv(Der.CONTEXT or 7, it.bytes)
        }
    }.toTypedArray()))

    fun create(keyPair: KeyPair, choice: KeyChoice, commonName: String, names: List<String>, validityDays: Int, now: Instant = Instant.now()): X509Certificate {
        val generalNames = names.map(::parseGeneralName)
        val name = X500Principal("CN=${Rdn.escapeValue(commonName)}").encoded
        val spki = keyPair.public.encoded
        val notBefore = now.minus(Duration.ofMinutes(5))
        return signedCertificate(name, name, spki, keyPair.private, choice, notBefore, now.plus(Duration.ofDays(validityDays.toLong())), leafExtensions(choice, generalNames, spki, includeClientAuth = false))
    }

    fun createCa(keyPair: KeyPair, commonName: String, now: Instant = Instant.now(), validityDays: Int = 3650): X509Certificate {
        val name = X500Principal("CN=${Rdn.escapeValue(commonName)}").encoded
        val spki = keyPair.public.encoded
        val keyId = subjectKeyIdentifier(spki)
        return signedCertificate(
            name, name, spki, keyPair.private, KeyChoice.RSA_3072,
            now.minus(Duration.ofMinutes(5)), now.plus(Duration.ofDays(validityDays.toLong())),
            listOf(
                extension("2.5.29.19", critical = true, Der.sequence(Der.tlv(Der.BOOLEAN, byteArrayOf(0xFF.toByte())))),
                extension("2.5.29.15", critical = true, Der.bitString(byteArrayOf(0x06), unusedBits = 1)),
                extension("2.5.29.14", critical = false, Der.octetString(keyId)),
            ),
        )
    }

    fun createIssued(
        keyPair: KeyPair,
        choice: KeyChoice,
        caCertificate: X509Certificate,
        caPrivateKey: PrivateKey,
        commonName: String,
        names: List<GeneralName>,
        validityDays: Int,
        now: Instant = Instant.now(),
    ): X509Certificate {
        require(validityDays in 1..825) { "Validity must be between 1 and 825 days" }
        require(names.isNotEmpty()) { "At least one DNS name, wildcard, or IP address is required" }
        val subject = X500Principal("CN=${Rdn.escapeValue(commonName)}").encoded
        val extensions = leafExtensions(choice, names, keyPair.public.encoded, includeClientAuth = true).toMutableList()
        extensions += extension(
            "2.5.29.35",
            critical = false,
            Der.sequence(Der.tlv(Der.CONTEXT, subjectKeyIdentifier(caCertificate.publicKey.encoded))),
        )
        return signedCertificate(
            subject, caCertificate.subjectX500Principal.encoded, keyPair.public.encoded, caPrivateKey, KeyChoice.RSA_3072,
            now.minus(Duration.ofMinutes(5)), now.plus(Duration.ofDays(validityDays.toLong())), extensions,
        )
    }

    /** PKCS#12 holding the private key and certificate, protected by [password]. */
    fun pkcs12(keyPair: KeyPair, certificate: X509Certificate, alias: String, password: CharArray): ByteArray {
        val store = KeyStore.getInstance("PKCS12")
        store.load(null, null)
        store.setKeyEntry(alias, keyPair.private, password, arrayOf(certificate))
        return java.io.ByteArrayOutputStream().also { store.store(it, password) }.toByteArray()
    }

    private fun leafExtensions(choice: KeyChoice, names: List<GeneralName>, spki: ByteArray, includeClientAuth: Boolean): List<ByteArray> {
        // digitalSignature (bit 0), plus keyEncipherment (bit 2) for RSA key transport.
        val keyUsage = if (choice.isRsa) Der.bitString(byteArrayOf(0xA0.toByte()), unusedBits = 5) else Der.bitString(byteArrayOf(0x80.toByte()), unusedBits = 7)
        return listOfNotNull(
            extension("2.5.29.19", critical = true, Der.sequence()),
            extension("2.5.29.15", critical = true, keyUsage),
            extension("2.5.29.37", critical = false, Der.sequence(*listOfNotNull(
                Der.oid("1.3.6.1.5.5.7.3.1"),
                Der.oid("1.3.6.1.5.5.7.3.2").takeIf { includeClientAuth },
            ).toTypedArray())),
            names.takeIf { it.isNotEmpty() }?.let(::subjectAltName),
            extension("2.5.29.14", critical = false, Der.octetString(subjectKeyIdentifier(spki))),
        )
    }

    private fun subjectKeyIdentifier(spki: ByteArray): ByteArray {
        val subjectPublicKey = Der.parse(spki).children()[1].content.drop(1).toByteArray()
        return MessageDigest.getInstance("SHA-1").digest(subjectPublicKey)
    }

    private fun signedCertificate(
        subject: ByteArray,
        issuer: ByteArray,
        publicKey: ByteArray,
        signer: PrivateKey,
        signatureChoice: KeyChoice,
        notBefore: Instant,
        notAfter: Instant,
        extensions: List<ByteArray>,
    ): X509Certificate {
        val algorithm = Der.sequence(*listOfNotNull(Der.oid(signatureChoice.signatureOid), Der.tlv(Der.NULL, ByteArray(0)).takeIf { signatureChoice.isRsa }).toTypedArray())
        val tbs = Der.sequence(
            Der.explicit(0, Der.integer(BigInteger.TWO)), Der.integer(serialNumber()), algorithm, issuer,
            Der.sequence(time(notBefore), time(notAfter)), subject, publicKey,
            Der.explicit(3, Der.sequence(*extensions.toTypedArray())),
        )
        val signature = Signature.getInstance(signatureChoice.signatureAlgorithm).run { initSign(signer); update(tbs); sign() }
        return CertificateFactory.getInstance("X.509").generateCertificate(ByteArrayInputStream(Der.sequence(tbs, algorithm, Der.bitString(signature)))) as X509Certificate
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

    private val IPV4 = Regex("^\\d{1,3}(?:\\.\\d{1,3}){3}$")
}
