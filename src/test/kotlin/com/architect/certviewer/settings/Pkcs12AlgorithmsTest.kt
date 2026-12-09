package com.architect.certviewer.settings

import com.architect.certviewer.TestPki
import com.architect.certviewer.asn1.Der
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.bouncycastle.asn1.ASN1EncodableVector
import org.bouncycastle.asn1.BERSequence
import org.bouncycastle.asn1.DEROctetString
import java.nio.file.Files
import java.security.KeyStore
import java.util.Base64

class Pkcs12AlgorithmsTest {
    @Test
    fun `inspects BER encoded PKCS12 containers`() {
        val algorithm = Der.sequence(Der.oid("1.2.840.113549.1.12.1.3"), Der.sequence(Der.octetString(ByteArray(8)), Der.integer(java.math.BigInteger.ONE)))
        val elements = ASN1EncodableVector().apply {
            add(org.bouncycastle.asn1.ASN1Integer(3))
            add(DEROctetString(algorithm))
        }
        val result = requireNotNull(Pkcs12AlgorithmInspector.inspect(BERSequence(elements).encoded))

        assertTrue(result.encryption.any { it.contains("3DES") })
        assertTrue(result.legacy)
    }

    @Test
    fun `detects legacy RC2-40 algorithm identifiers`() {
        val algorithm = Der.sequence(Der.oid("1.2.840.113549.1.12.1.6"), Der.sequence(Der.octetString(ByteArray(8)), Der.integer(java.math.BigInteger.ONE)))
        val pfx = Der.sequence(Der.integer(java.math.BigInteger.valueOf(3)), Der.sequence(algorithm))
        val result = requireNotNull(Pkcs12AlgorithmInspector.inspect(pfx))
        assertEquals(listOf("RC2-40-CBC (PKCS#12 PBE/SHA-1)"), result.encryption)
        assertTrue(result.legacy)
    }

    @Test
    fun `opens an OpenSSL legacy RC2 3DES SHA1 store`() {
        val directory = Files.createTempDirectory("certview-legacy-p12-")
        try {
            val key = directory.resolve("key.pem")
            val cert = directory.resolve("cert.pem")
            val store = directory.resolve("legacy.p12")
            val keyPem = "-----BEGIN PRIVATE KEY-----\n" +
                Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(TestPki.rsaKey.private.encoded) +
                "\n-----END PRIVATE KEY-----\n"
            Files.writeString(key, keyPem)
            Files.writeString(cert, TestPki.pem("CERTIFICATE", TestPki.certificate("legacy.example.test").encoded))
            val process = ProcessBuilder(
                "openssl", "pkcs12", "-export", "-legacy", "-inkey", key.toString(), "-in", cert.toString(),
                "-out", store.toString(), "-passout", "pass:changeit", "-name", "legacy",
                "-keypbe", "PBE-SHA1-3DES", "-certpbe", "PBE-SHA1-RC2-40", "-macalg", "sha1",
            ).redirectErrorStream(true).start()
            val output = process.inputStream.bufferedReader().readText()
            assertEquals(output, 0, process.waitFor())

            val bytes = Files.readAllBytes(store)
            val algorithms = requireNotNull(Pkcs12AlgorithmInspector.inspect(bytes))
            assertTrue(algorithms.encryption.any { it.contains("RC2-40") })
            assertTrue(algorithms.encryption.any { it.contains("3DES") })
            assertEquals("SHA-1", algorithms.mac)
            val keyStore = KeyStore.getInstance("PKCS12")
            bytes.inputStream().use { keyStore.load(it, "changeit".toCharArray()) }
            assertTrue(keyStore.containsAlias("legacy"))
        } finally {
            directory.toFile().deleteRecursively()
        }
    }
}
