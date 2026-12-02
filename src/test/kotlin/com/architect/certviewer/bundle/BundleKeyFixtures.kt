package com.architect.certviewer.bundle

import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openssl.jcajce.JcaMiscPEMGenerator
import org.bouncycastle.openssl.jcajce.JcaPEMWriter
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8EncryptorBuilder
import org.bouncycastle.openssl.jcajce.JcePEMEncryptorBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.util.io.pem.PemObject
import org.bouncycastle.util.io.pem.PemObjectGenerator
import java.io.StringWriter
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.interfaces.ECPrivateKey
import java.security.interfaces.EdECPrivateKey
import java.security.spec.ECGenParameterSpec
import java.util.Date

/**
 * Keys and certificates generated at test time, so no private key is committed.
 * Root → intermediate → leaf, each signed by the next one up.
 */
object BundleKeyFixtures {
    private const val DAY = 24L * 60 * 60 * 1000
    private val PASSWORD = "certview-test".toCharArray()
    private val BC = BouncyCastleProvider()

    val rootKey: KeyPair by lazy { rsa() }
    val intermediateKey: KeyPair by lazy { rsa() }
    val leafKey: KeyPair by lazy { rsa() }

    val root: String by lazy { certificate("CertView Key Test Root CA", "CertView Key Test Root CA", rootKey, rootKey, ca = true, serial = 1) }
    val intermediate: String by lazy {
        certificate("CertView Key Test Intermediate CA", "CertView Key Test Root CA", intermediateKey, rootKey, ca = true, serial = 2)
    }
    val leaf: String by lazy {
        certificate("keys.example.test", "CertView Key Test Intermediate CA", leafKey, intermediateKey, ca = false, serial = 3)
    }

    fun rsa(): KeyPair = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()

    fun ec(curve: String = "secp256r1"): KeyPair = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec(curve)) }.generateKeyPair()

    fun edDsa(curve: String): KeyPair = KeyPairGenerator.getInstance(curve).generateKeyPair()

    /** Self-signed certificate for [key], signed with the algorithm that fits its type. */
    fun selfSigned(cn: String, key: KeyPair): String = certificate(cn, cn, key, key, ca = false, serial = 10)

    /** `-----BEGIN PRIVATE KEY-----` */
    fun pkcs8(key: KeyPair): String = pem(JcaPKCS8Generator(key.private, null))

    /** Traditional OpenSSL format: `RSA PRIVATE KEY` (PKCS#1) or `EC PRIVATE KEY` (SEC1). */
    fun traditional(key: KeyPair): String {
        val ecKey = key.private as? ECPrivateKey ?: return pem(JcaMiscPEMGenerator(key.private))
        // Like `openssl ecparam -genkey`: SEC1 with the named curve and the public key, which BouncyCastle omits for JDK keys.
        val sec1 = org.bouncycastle.asn1.sec.ECPrivateKey(
            ecKey.params.order.bitLength(),
            ecKey.s,
            SubjectPublicKeyInfo.getInstance(key.public.encoded).publicKeyData,
            PrivateKeyInfo.getInstance(ecKey.encoded).privateKeyAlgorithm.parameters,
        )
        return pem(PemObject("EC PRIVATE KEY", sec1.encoded))
    }

    /** `-----BEGIN ENCRYPTED PRIVATE KEY-----` */
    fun encryptedPkcs8(key: KeyPair): String =
        pem(JcaPKCS8Generator(key.private, JceOpenSSLPKCS8EncryptorBuilder(JcaPKCS8Generator.AES_256_CBC).setProvider(BC).setPassword(PASSWORD).build()))

    /** Traditional format with `Proc-Type: 4,ENCRYPTED` headers. */
    fun encryptedTraditional(key: KeyPair): String =
        pem(JcaMiscPEMGenerator(key.private, JcePEMEncryptorBuilder("AES-256-CBC").setProvider(BC).build(PASSWORD)))

    private fun certificate(subjectCn: String, issuerCn: String, subject: KeyPair, signer: KeyPair, ca: Boolean, serial: Long): String {
        val now = System.currentTimeMillis()
        val builder = JcaX509v3CertificateBuilder(
            X500Name("CN=$issuerCn"),
            BigInteger.valueOf(serial),
            Date(now - DAY),
            Date(now + 365 * DAY),
            X500Name("CN=$subjectCn"),
            subject.public,
        ).addExtension(Extension.basicConstraints, true, BasicConstraints(ca))
        val algorithm = when (signer.private.algorithm) {
            "RSA" -> "SHA256withRSA"
            "EC" -> "SHA256withECDSA"
            "EdDSA" -> (signer.private as EdECPrivateKey).params.name
            else -> signer.private.algorithm
        }
        val holder = builder.build(JcaContentSignerBuilder(algorithm).build(signer.private))
        return pem(JcaMiscPEMGenerator(JcaX509CertificateConverter().getCertificate(holder)))
    }

    private fun pem(generator: PemObjectGenerator): String = StringWriter().also { out -> JcaPEMWriter(out).use { it.writeObject(generator) } }.toString()
}
