package com.architect.certviewer.ca

import com.architect.certviewer.tools.SelfSignedCertificates
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertThrows
import org.junit.Test
import java.nio.file.Files
import java.security.KeyStore
import java.security.SecureRandom
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64

class LocalDevCaTest {
    @Test
    fun createsEncryptedCaAndIssuesInteropExportsWithDnsWildcardAndIpSans() {
        val directory = Files.createTempDirectory("certview-local-ca-")
        try {
            val paths = LocalDevCa.Paths(directory)
            val caPassword = randomPassword()
            val outputPassword = randomPassword()
            val info = LocalDevCa.create(paths, caPassword, "CertView Local Dev CA test@host", Instant.parse("2026-12-06T12:00:00Z"))
            assertEquals("CertView Local Dev CA test@host", info.name)
            assertFalse(String(Files.readAllBytes(paths.store), Charsets.ISO_8859_1).contains("PRIVATE KEY"))

            val names = SelfSignedCertificates.parseGeneralNames("localhost, api.example.test, *.dev.example.test, 127.0.0.1, ::1")
            val issued = LocalDevCa.issue(paths, caPassword, names, 825, outputPassword, Instant.parse("2026-12-06T12:00:00Z"))
            val ca = CertificateFactory.getInstance("X.509").generateCertificate(Files.newInputStream(paths.certificate)) as X509Certificate
            issued.certificate.verify(ca.publicKey)
            assertEquals(-1, issued.certificate.basicConstraints)
            val sans = issued.certificate.subjectAlternativeNames.map { it[1].toString() }
            assertTrue(sans.containsAll(listOf("localhost", "api.example.test", "*.dev.example.test", "127.0.0.1", "0:0:0:0:0:0:0:1")))
            assertTrue(issued.privateKeyPem.contains("BEGIN ENCRYPTED PRIVATE KEY"))

            val leaf = directory.resolve("leaf.pem").also { Files.writeString(it, issued.certificatePem) }
            val key = directory.resolve("leaf-key.pem").also { Files.writeString(it, issued.privateKeyPem) }
            val p12 = directory.resolve("leaf.p12").also { Files.write(it, issued.pkcs12) }
            val jks = directory.resolve("leaf.jks").also { Files.write(it, issued.jks) }
            assertCommand("openssl", "verify", "-CAfile", paths.certificate.toString(), leaf.toString())
            assertCommand("openssl", "pkey", "-in", key.toString(), "-passin", "pass:${String(outputPassword)}", "-noout")
            assertCommand("keytool", "-list", "-storetype", "PKCS12", "-keystore", p12.toString(), "-storepass", String(outputPassword))
            assertCommand("keytool", "-list", "-storetype", "JKS", "-keystore", jks.toString(), "-storepass", String(outputPassword))
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    @Test
    fun validatesInputsAndBuildsExactTrustCommands() {
        val names = SelfSignedCertificates.parseGeneralNames("LOCALHOST *.example.test 127.0.0.1 ::1 localhost")
        assertEquals(4, names.size)
        assertThrows(IllegalArgumentException::class.java) { SelfSignedCertificates.parseGeneralNames("bad_name") }
        val directory = Files.createTempDirectory("certview-local-ca-")
        try {
            val paths = LocalDevCa.Paths(directory)
            val caPassword = randomPassword()
            LocalDevCa.create(paths, caPassword, "CertView Local Dev CA test@host")
            assertThrows(IllegalArgumentException::class.java) {
                LocalDevCa.issue(paths, caPassword, names, 826, randomPassword())
            }
            assertTrue(LocalDevCa.trustCommand(LocalDevCa.TrustStore.OS, LocalDevCa.TrustOperation.INSTALL, paths.certificate, "Linux").contains("update-ca-certificates"))
            assertTrue(LocalDevCa.trustCommand(LocalDevCa.TrustStore.OS, LocalDevCa.TrustOperation.UNINSTALL, paths.certificate, "Mac OS X", caName = "CertView Local Dev CA test@host").contains("delete-certificate"))
            assertTrue(LocalDevCa.trustCommand(LocalDevCa.TrustStore.OS, LocalDevCa.TrustOperation.INSTALL, paths.certificate, "Windows 11").contains("certutil -addstore -user Root"))
            assertTrue(LocalDevCa.trustCommand(LocalDevCa.TrustStore.JDK, LocalDevCa.TrustOperation.INSTALL, paths.certificate, "Linux", javaHome = java.nio.file.Path.of("/opt/jdk")).contains("-importcert"))
        } finally {
            directory.toFile().deleteRecursively()
        }
    }

    private fun randomPassword(): CharArray = Base64.getUrlEncoder().withoutPadding().encodeToString(ByteArray(18).also(SecureRandom()::nextBytes)).toCharArray()

    private fun assertCommand(vararg command: String) {
        val process = ProcessBuilder(*command).redirectErrorStream(true).start()
        val output = process.inputStream.bufferedReader().readText()
        assertTrue("${command.joinToString(" ")} failed:\n$output", process.waitFor() == 0)
    }
}
