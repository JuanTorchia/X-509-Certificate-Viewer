package com.architect.certviewer.settings

import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.ASN1Sequence
import org.bouncycastle.asn1.pkcs.PBKDF2Params
import org.bouncycastle.asn1.pkcs.Pfx
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import java.io.IOException
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/** The store's MAC is valid PKCS#12 but cannot be verified here, so the password cannot be checked. */
class UnsupportedPkcs12MacException(message: String) : IOException(message)

/**
 * RFC 9579 PBMAC1 for PKCS#12, which JDKs before 26 reject as an unknown MAC algorithm.
 * The MAC is verified here and the store handed back without it, so the JDK only decrypts.
 */
object Pkcs12Pbmac1 {
    const val OID = "1.2.840.113549.1.5.14"
    private const val PBKDF2 = "1.2.840.113549.1.5.12"
    private const val HMAC_SHA1 = "1.2.840.113549.2.7"
    private val hmacs = mapOf(
        HMAC_SHA1 to "SHA1",
        "1.2.840.113549.2.8" to "SHA224",
        "1.2.840.113549.2.9" to "SHA256",
        "1.2.840.113549.2.10" to "SHA384",
        "1.2.840.113549.2.11" to "SHA512",
    )

    data class Params(val prf: String?, val hmac: String?, val salt: ByteArray, val iterations: Int, val keyLength: Int?)

    fun isPbmac1(data: ByteArray): Boolean =
        runCatching { Pfx.getInstance(data).macData?.mac?.algorithmId?.algorithm?.id == OID }.getOrDefault(false)

    /** Hash names ("SHA256") of the PBKDF2 PRF and of the HMAC, or null for an OID this code does not know. */
    fun params(algorithm: AlgorithmIdentifier): Params {
        val sequence = ASN1Sequence.getInstance(algorithm.parameters)
        val kdf = AlgorithmIdentifier.getInstance(sequence.getObjectAt(0))
        val scheme = AlgorithmIdentifier.getInstance(sequence.getObjectAt(1))
        if (kdf.algorithm.id != PBKDF2) throw UnsupportedPkcs12MacException("PBMAC1 key derivation ${kdf.algorithm.id} is not supported")
        val pbkdf2 = PBKDF2Params.getInstance(kdf.parameters)
        return Params(
            prf = hmacs[pbkdf2.prf.algorithm.id],
            hmac = hmacs[scheme.algorithm.id],
            salt = pbkdf2.salt,
            iterations = pbkdf2.iterationCount.intValueExact(),
            keyLength = pbkdf2.keyLength?.intValueExact(),
        )
    }

    /**
     * Returns [data] without its MAC once the MAC verifies under [password].
     * Throws [UnsupportedPkcs12MacException] when the MAC cannot be checked, and a plain
     * [IOException] when it does not match (wrong password or a modified file).
     */
    fun verifyAndStrip(data: ByteArray, password: CharArray): ByteArray {
        val pfx = Pfx.getInstance(data)
        val digest = pfx.macData.mac
        val params = try {
            params(digest.algorithmId)
        } catch (e: UnsupportedPkcs12MacException) {
            throw e
        } catch (e: Exception) {
            throw UnsupportedPkcs12MacException("Malformed PBMAC1 parameters")
        }
        val prf = params.prf ?: throw UnsupportedPkcs12MacException("PBMAC1 PBKDF2 PRF is not supported")
        val hmac = params.hmac ?: throw UnsupportedPkcs12MacException("PBMAC1 HMAC is not supported")
        val keyLength = params.keyLength ?: throw UnsupportedPkcs12MacException("PBMAC1 PBKDF2 key length is missing")
        val mac = Mac.getInstance("Hmac$hmac")
        // A key shorter than the HMAC output weakens the MAC; OpenSSL refuses it too.
        if (keyLength < mac.macLength) {
            throw UnsupportedPkcs12MacException("PBMAC1 key of $keyLength bytes is shorter than the ${mac.macLength}-byte HMAC-$hmac output")
        }
        // The JDK's PBKDF2 encodes the password as UTF-8, as RFC 9579 requires.
        val spec = PBEKeySpec(password, params.salt, params.iterations, keyLength * 8)
        val key = try {
            SecretKeyFactory.getInstance("PBKDF2WithHmac$prf").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
        val expected = try {
            mac.init(SecretKeySpec(key, mac.algorithm))
            mac.doFinal(ASN1OctetString.getInstance(pfx.authSafe.content).octets)
        } finally {
            key.fill(0)
        }
        if (!MessageDigest.isEqual(expected, digest.digest)) {
            throw IOException("PKCS#12 integrity check failed: wrong password or modified file")
        }
        return Pfx(pfx.authSafe, null).getEncoded(ASN1Encoding.DER)
    }
}
