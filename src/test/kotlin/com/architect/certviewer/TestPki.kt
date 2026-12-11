package com.architect.certviewer

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.CRLReason
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.ExtensionsGenerator
import org.bouncycastle.asn1.x509.GeneralName
import org.bouncycastle.asn1.x509.GeneralNames
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.AccessDescription
import org.bouncycastle.asn1.x509.AuthorityInformationAccess
import org.bouncycastle.asn1.x509.CRLDistPoint
import org.bouncycastle.asn1.x509.DistributionPoint
import org.bouncycastle.asn1.x509.DistributionPointName
import org.bouncycastle.cert.jcajce.JcaX509CRLConverter
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.X509v2CRLBuilder
import org.bouncycastle.jce.ECNamedCurveTable
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS10CertificationRequestBuilder
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.cert.CertificateFactory
import java.security.cert.X509CRL
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.Date

/** Certificates, requests and CRLs generated at test time, so no private key is committed. */
object TestPki {
    val rsaKey: KeyPair by lazy { rsa(2048) }

    fun rsa(bits: Int): KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(bits) }.generateKeyPair()

    fun ec(curve: String = "secp256r1"): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    /** For curves the JDK no longer implements, such as secp224r1. */
    fun bouncyCastleEc(curve: String): KeyPair =
        KeyPairGenerator.getInstance("EC", BouncyCastleProvider()).apply { initialize(ECNamedCurveTable.getParameterSpec(curve)) }.generateKeyPair()

    fun certificate(
        cn: String,
        notBefore: Instant = Instant.now().minus(Duration.ofDays(1)),
        notAfter: Instant = Instant.now().plus(Duration.ofDays(365)),
        key: KeyPair = rsaKey,
        issuerCn: String = cn,
        issuerKey: KeyPair = key,
        serial: Long = 1,
        ca: Boolean = false,
        /** `DNS:name` or `IP:address` entries for the Subject Alternative Name extension. */
        sans: List<String> = emptyList(),
        ocspUrl: String? = null,
        crlUrl: String? = null,
        ctLogged: Boolean = false,
        extendedKeyUsage: List<KeyPurposeId> = emptyList(),
    ): X509Certificate {
        val holder = JcaX509v3CertificateBuilder(
            X500Name("CN=$issuerCn"),
            BigInteger.valueOf(serial),
            Date.from(notBefore),
            Date.from(notAfter),
            X500Name("CN=$cn"),
            key.public,
        ).apply {
            if (ca) addExtension(Extension.basicConstraints, true, BasicConstraints(true))
            if (sans.isNotEmpty()) {
                val names = sans.map { if (it.startsWith("IP:")) GeneralName(GeneralName.iPAddress, it.removePrefix("IP:")) else GeneralName(GeneralName.dNSName, it.removePrefix("DNS:")) }
                addExtension(Extension.subjectAlternativeName, false, GeneralNames(names.toTypedArray()))
            }
            if (ocspUrl != null) addExtension(Extension.authorityInfoAccess, false, AuthorityInformationAccess(AccessDescription(AccessDescription.id_ad_ocsp, GeneralName(GeneralName.uniformResourceIdentifier, ocspUrl))))
            if (extendedKeyUsage.isNotEmpty()) addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(extendedKeyUsage.toTypedArray()))
            if (ctLogged) addExtension(ASN1ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2"), false, byteArrayOf(0, 0))
            if (crlUrl != null) {
                val names = GeneralNames(GeneralName(GeneralName.uniformResourceIdentifier, crlUrl))
                addExtension(Extension.cRLDistributionPoints, false, CRLDistPoint(arrayOf(DistributionPoint(DistributionPointName(DistributionPointName.FULL_NAME, names), null, null))))
            }
        }.build(signer(issuerKey))
        return JcaX509CertificateConverter().getCertificate(holder)
    }

    fun csr(cn: String, key: KeyPair = rsaKey, dnsNames: List<String> = emptyList()): ByteArray {
        val builder = JcaPKCS10CertificationRequestBuilder(X500Name("CN=$cn"), key.public)
        if (dnsNames.isNotEmpty()) {
            val extensions = ExtensionsGenerator()
            extensions.addExtension(Extension.subjectAlternativeName, false, GeneralNames(dnsNames.map { GeneralName(GeneralName.dNSName, it) }.toTypedArray()))
            builder.addAttribute(PKCSObjectIdentifiers.pkcs_9_at_extensionRequest, extensions.generate())
        }
        return builder.build(signer(key)).encoded
    }

    fun crl(issuerCn: String = "CertView Test CA", key: KeyPair = rsaKey, revokedSerials: List<Long> = listOf(7), nextUpdate: Instant = Instant.now().plus(Duration.ofDays(7))): X509CRL {
        val now = Date()
        val builder = X509v2CRLBuilder(X500Name("CN=$issuerCn"), now).setNextUpdate(Date.from(nextUpdate))
        revokedSerials.forEach { builder.addCRLEntry(BigInteger.valueOf(it), now, CRLReason.keyCompromise) }
        return JcaX509CRLConverter().getCRL(builder.build(signer(key)))
    }

    /** Certificates-only PKCS#7 SignedData, as `openssl crl2pkcs7 -nocrl` writes it. */
    fun pkcs7(certificates: List<X509Certificate>): ByteArray =
        CertificateFactory.getInstance("X.509").generateCertPath(certificates).getEncoded("PKCS7")

    fun pem(type: String, der: ByteArray): String =
        "-----BEGIN $type-----\n" + Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der) + "\n-----END $type-----\n"

    private fun signer(key: KeyPair) = JcaContentSignerBuilder(if (key.private.algorithm in setOf("EC", "ECDSA")) "SHA256withECDSA" else "SHA256withRSA").build(key.private)
}
