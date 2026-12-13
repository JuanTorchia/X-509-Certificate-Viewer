package com.architect.certviewer.settings

import com.architect.certviewer.X509ParserService
import org.bouncycastle.asn1.ASN1Encodable
import org.bouncycastle.asn1.ASN1Encoding
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.ASN1OctetString
import org.bouncycastle.asn1.DERSequence
import org.bouncycastle.asn1.pkcs.MacData
import org.bouncycastle.asn1.pkcs.PBKDF2Params
import org.bouncycastle.asn1.pkcs.Pfx
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.DigestInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/** Fixtures carry an RFC 9579 PBMAC1 MAC, which JDKs before 26 cannot verify. */
class Pkcs12Pbmac1Test {
    private val parser = X509ParserService()

    @Test
    fun `opens an OpenSSL PBMAC1 store with the right password`() {
        val certs = parser.parseKeystore(fixture("pbmac1-openssl.p12"), "changeit".toCharArray(), "PKCS12")
        assertEquals(listOf("CN=pbmac1-openssl.example.test"), certs.map { it.subjectX500Principal.name })
    }

    @Test
    fun `opens a keytool PBMAC1 store with the right password`() {
        val certs = parser.parseKeystore(fixture("pbmac1-keytool.p12"), "changeit".toCharArray(), "PKCS12")
        assertEquals(listOf("CN=pbmac1-keytool.example.test"), certs.map { it.subjectX500Principal.name })
    }

    @Test
    fun `derives the PBMAC1 key from the UTF-8 password with its own PRF`() {
        val certs = parser.parseKeystore(fixture("pbmac1-sha512-utf8.p12"), "contraseña".toCharArray(), "PKCS12")
        assertEquals(listOf("CN=pbmac1-openssl.example.test"), certs.map { it.subjectX500Principal.name })
    }

    @Test
    fun `rejects a wrong password as a failed integrity check`() {
        for (name in listOf("pbmac1-openssl.p12", "pbmac1-keytool.p12", "pbmac1-sha512-utf8.p12")) {
            val error = assertThrows(IOException::class.java) {
                parser.parseKeystore(fixture(name), "wrong".toCharArray(), "PKCS12")
            }
            assertFalse(name, error is UnsupportedPkcs12MacException)
        }
    }

    @Test
    fun `refuses a PBMAC1 key shorter than the HMAC output even when the MAC matches`() {
        val store = resign(fixture("pbmac1-openssl.p12"), "changeit".toCharArray(), keyLength = 16)
        val error = assertThrows(UnsupportedPkcs12MacException::class.java) {
            parser.parseKeystore(store, "changeit".toCharArray(), "PKCS12")
        }
        assertTrue(error.message, error.message!!.contains("16"))
    }

    @Test
    fun `reports an unknown PBMAC1 HMAC as unsupported, not as a wrong password`() {
        val store = resign(fixture("pbmac1-openssl.p12"), "changeit".toCharArray(), keyLength = 32, hmacOid = "1.2.3.4")
        assertThrows(UnsupportedPkcs12MacException::class.java) {
            parser.parseKeystore(store, "changeit".toCharArray(), "PKCS12")
        }
    }

    @Test
    fun `names the PBMAC1 MAC algorithm`() {
        assertEquals("PBMAC1 (PBKDF2-HMAC-SHA256, HMAC-SHA256)", Pkcs12AlgorithmInspector.inspect(fixture("pbmac1-openssl.p12"))?.mac)
        assertEquals("PBMAC1 (PBKDF2-HMAC-SHA512, HMAC-SHA256)", Pkcs12AlgorithmInspector.inspect(fixture("pbmac1-sha512-utf8.p12"))?.mac)
    }

    private fun fixture(name: String): ByteArray =
        requireNotNull(javaClass.getResourceAsStream("/pkcs12/$name")) { name }.use { it.readBytes() }

    /** Rebuilds the PBMAC1 MAC with HMAC-SHA256 under the given key length, as a hostile writer could. */
    private fun resign(data: ByteArray, password: CharArray, keyLength: Int, hmacOid: String = HMAC_SHA256): ByteArray {
        val pfx = Pfx.getInstance(data)
        val salt = ByteArray(16) { it.toByte() }
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        val key = factory.generateSecret(PBEKeySpec(password, salt, 1000, keyLength * 8)).encoded
        val mac = Mac.getInstance("HmacSHA256").apply { init(SecretKeySpec(key, "HmacSHA256")) }
        val content = ASN1OctetString.getInstance(pfx.authSafe.content).octets
        val kdf = AlgorithmIdentifier(
            ASN1ObjectIdentifier("1.2.840.113549.1.5.12"),
            PBKDF2Params(salt, 1000, keyLength, AlgorithmIdentifier(ASN1ObjectIdentifier(HMAC_SHA256))),
        )
        val params = DERSequence(arrayOf<ASN1Encodable>(kdf, AlgorithmIdentifier(ASN1ObjectIdentifier(hmacOid))))
        val digest = DigestInfo(AlgorithmIdentifier(ASN1ObjectIdentifier("1.2.840.113549.1.5.14"), params), mac.doFinal(content))
        val macData = MacData(digest, "NOT USED".toByteArray(), 1)
        return Pfx(pfx.authSafe, macData).getEncoded(ASN1Encoding.DER)
    }

    private companion object {
        const val HMAC_SHA256 = "1.2.840.113549.2.9"
    }
}
