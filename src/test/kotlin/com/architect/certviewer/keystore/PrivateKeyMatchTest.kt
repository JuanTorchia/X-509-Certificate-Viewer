package com.architect.certviewer.keystore

import com.architect.certviewer.TestTools
import com.architect.certviewer.TestTools.run
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class PrivateKeyMatchTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val password = "changeit"
    private val openssl get() = TestTools.openssl!!
    private val keytool get() = TestTools.keytool!!

    private class Pair(val name: String, val keyFile: File, val certificateFile: File) {
        val key: String get() = keyFile.readText()
        val certificate: ByteArray get() = certificateFile.readBytes()
    }

    @Test
    fun `imports a private key only with its own certificate`() {
        assumeTrue(TestTools.openssl != null)
        val pairs = listOf(
            "rsa-1" to RSA, "rsa-2" to RSA, "p256-1" to P256, "p256-2" to P256, "p384" to P384,
            "ed25519-1" to ED25519, "ed25519-2" to ED25519, "ed448" to ED448, "dsa-1" to DSA, "dsa-2" to DSA,
        ).map { (name, algorithm) -> pair(name, algorithm) }

        for (key in pairs) for (certificate in pairs) {
            for (type in listOf("JKS", "PKCS12")) {
                val manager = KeystoreManager.create(type)
                val import = { manager.importPrivateKey("server", key.key, certificate.certificate, password.toCharArray()) }
                if (key === certificate) {
                    import()
                } else {
                    val error = assertThrows("${key.name} with ${certificate.name}", IllegalArgumentException::class.java) { import() }
                    assertTrue(error.message!!, error.message!!.contains("does not match"))
                    assertTrue(manager.entries().isEmpty())
                }
            }
        }
    }

    @Test
    fun `keytool and OpenSSL read the imported key for every algorithm`() {
        assumeTrue(TestTools.openssl != null && TestTools.keytool != null)
        for ((name, algorithm) in listOf("rsa" to RSA, "p256" to P256, "p384" to P384, "ed25519" to ED25519, "ed448" to ED448)) {
            val pair = pair(name, algorithm)
            val store = File(folder.root, "$name.p12")
            store.writeBytes(KeystoreManager.create("PKCS12").apply { importPrivateKey("server", pair.key, pair.certificate, password.toCharArray()) }.bytes(password.toCharArray()))

            assertTrue(name, run(keytool, "-J-Duser.language=en", "-list", "-keystore", store.path, "-storetype", "PKCS12", "-storepass", password).contains("PrivateKeyEntry"))
            val exported = File(folder.root, "$name-exported.pem").apply { writeText(run(openssl, "pkcs12", "-in", store.path, "-nocerts", "-nodes", "-passin", "pass:$password")) }
            assertEquals(name, run(openssl, "x509", "-in", pair.certificateFile.path, "-noout", "-pubkey").trim(), run(openssl, "pkey", "-in", exported.path, "-pubout").trim())
        }
    }

    @Test
    fun `keys in the traditional RSA and EC formats are compared too`() {
        assumeTrue(TestTools.openssl != null)
        for (algorithm in listOf(RSA, P256)) {
            val own = pair("own", algorithm)
            val other = pair("other", algorithm)
            val traditional = run(openssl, "pkey", "-in", own.keyFile.path, "-traditional")
            assertTrue(traditional, Regex("BEGIN (RSA|EC) PRIVATE KEY").containsMatchIn(traditional))
            val manager = KeystoreManager.create("PKCS12")
            manager.importPrivateKey("own", traditional, own.certificate, password.toCharArray())
            assertThrows(IllegalArgumentException::class.java) { manager.importPrivateKey("other", traditional, other.certificate, password.toCharArray()) }
        }
    }

    private fun pair(name: String, algorithm: List<String>): Pair {
        val key = File(folder.root, "$name.key")
        val certificate = File(folder.root, "$name.pem")
        if (algorithm == DSA) {
            val parameters = File(folder.root, "$name.params")
            run(openssl, "genpkey", "-genparam", "-algorithm", "DSA", "-pkeyopt", "dsa_paramgen_bits:2048", "-pkeyopt", "dsa_paramgen_q_bits:256", "-out", parameters.path)
            run(openssl, "genpkey", "-paramfile", parameters.path, "-out", key.path)
        } else {
            run(openssl, "genpkey", *algorithm.toTypedArray(), "-out", key.path)
        }
        run(openssl, "req", "-x509", "-key", key.path, "-subj", "/CN=$name.example.test", "-days", "30", "-out", certificate.path)
        return Pair(name, key, certificate)
    }

    private companion object {
        val RSA = listOf("-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048")
        val P256 = listOf("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256")
        val P384 = listOf("-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384")
        val ED25519 = listOf("-algorithm", "ED25519")
        val ED448 = listOf("-algorithm", "ED448")
        val DSA = listOf("-algorithm", "DSA")
    }
}
