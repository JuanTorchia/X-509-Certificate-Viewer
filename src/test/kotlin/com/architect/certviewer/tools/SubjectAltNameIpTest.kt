package com.architect.certviewer.tools

import com.architect.certviewer.TestTools
import com.architect.certviewer.TestTools.execute
import com.architect.certviewer.TestTools.run
import com.architect.certviewer.keystore.KeystoreManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import javax.security.auth.x500.X500Principal

class SubjectAltNameIpTest {
    @get:Rule
    val folder = TemporaryFolder()

    private val addresses = listOf("127.0.0.1", "192.0.2.10", "::1", "2001:db8::10", "2001:db8:1:2:3:4:5:6")
    private val names = listOf("localhost") + addresses
    private val password = "changeit".toCharArray()
    private val openssl get() = TestTools.openssl!!

    @Before
    fun requireOpenssl() = assumeTrue(TestTools.openssl != null)

    @Test
    fun `OpenSSL verifies self-signed certificates for IPv4 and IPv6 addresses`() {
        for (choice in listOf(KeyChoice.RSA_2048, KeyChoice.EC_P256)) {
            val generated = SelfSignedCertificates.create(choice.generate(), choice, "localhost", names, 30)
            val stored = KeystoreManager.create("PKCS12").generateSelfSigned("server", password, choice, "localhost", names, 30)
            for (certificate in listOf(generated, stored)) {
                val file = save("self-signed.pem", CertificateTools.toPem(listOf(certificate)))
                assertVerifies(file, file)
            }
        }
    }

    @Test
    fun `OpenSSL copies the IP entries of a CSR to the certificate it issues`() {
        val caKey = File(folder.root, "ca.key")
        val ca = File(folder.root, "ca.pem")
        run(openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", caKey.path, "-out", ca.path, "-subj", "/CN=CertView SAN test", "-days", "30")
        for (choice in listOf(KeyChoice.RSA_2048, KeyChoice.EC_P256)) {
            val request = save("request.csr", KeystoreManager.create("PKCS12").generateCsr("request", password, choice, X500Principal("CN=localhost"), names))
            val issued = File(folder.root, "issued.pem")
            run(openssl, "x509", "-req", "-in", request.path, "-CA", ca.path, "-CAkey", caKey.path, "-CAcreateserial", "-copy_extensions", "copy", "-days", "30", "-out", issued.path)
            assertVerifies(ca, issued)
        }
    }

    @Test
    fun `rejects mistyped addresses and IPv6 zones`() {
        for (value in listOf("10.0.0.256", "2001:db8::1::2", "fe80::1%1")) {
            assertThrows(value, IllegalArgumentException::class.java) { SelfSignedCertificates.parseGeneralName(value) }
        }
    }

    private fun save(name: String, content: String) = File(folder.root, name).apply { writeText(content) }

    private fun assertVerifies(ca: File, certificate: File) {
        for (address in addresses) {
            val (exitCode, output) = execute(openssl, "verify", "-CAfile", ca.path, "-verify_ip", address, certificate.path)
            assertEquals("$address: $output", 0, exitCode)
        }
        run(openssl, "verify", "-CAfile", ca.path, "-verify_hostname", "localhost", certificate.path)
        assertNotEquals(0, execute(openssl, "verify", "-CAfile", ca.path, "-verify_ip", "192.0.2.11", certificate.path).first)
    }
}
