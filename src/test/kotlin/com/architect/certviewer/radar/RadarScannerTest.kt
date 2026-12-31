package com.architect.certviewer.radar

import com.architect.certviewer.TestPki
import com.architect.certviewer.settings.KeystorePasswords
import com.intellij.openapi.application.WriteAction
import com.intellij.openapi.progress.EmptyProgressIndicator
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import java.io.ByteArrayOutputStream
import java.security.KeyStore
import java.time.Duration
import java.time.Instant

class RadarScannerTest : BasePlatformTestCase() {
    private val password = "radar-test".toCharArray()

    fun testScansCertificateFilesAndSkipsExcludedPaths() {
        val expired = TestPki.certificate("expired.example.test", notBefore = Instant.now().minus(Duration.ofDays(400)), notAfter = Instant.now().minus(Duration.ofDays(5)))
        myFixture.addFileToProject("certs/expired.pem", TestPki.pem("CERTIFICATE", expired.encoded))
        myFixture.addFileToProject("fixtures/also-expired.crt", TestPki.pem("CERTIFICATE", expired.encoded))
        myFixture.addFileToProject("notes.txt", TestPki.pem("CERTIFICATE", expired.encoded))

        val report = RadarScanner(project, 30, listOf("fixtures/**")).scan(EmptyProgressIndicator())

        val expiredFindings = report.findings.filter { it.issue.kind == RadarKind.EXPIRED }
        assertEquals(listOf("certs/expired.pem"), expiredFindings.map { it.path.substringAfter("src/") })
        assertEquals(1, report.scannedFiles)
    }

    fun testReadsKeystoresOnlyWithARememberedPassword() {
        val expiring = TestPki.certificate("store.example.test", notBefore = Instant.now().minus(Duration.ofDays(365)), notAfter = Instant.now().plus(Duration.ofDays(10)), ca = true)
        val store = binaryFile("store.p12", keystore(expiring))

        val locked = RadarScanner(project, 30, emptyList()).scan(EmptyProgressIndicator())
        assertEquals(listOf(RadarKind.LOCKED_KEYSTORE), locked.findings.map { it.issue.kind })

        KeystorePasswords.remember(store, password)
        try {
            val unlocked = RadarScanner(project, 30, emptyList()).scan(EmptyProgressIndicator())
            assertEquals(listOf(RadarKind.EXPIRING), unlocked.findings.map { it.issue.kind })
            assertEquals("store.example.test", unlocked.findings.single().issue.certificate)
        } finally {
            KeystorePasswords.forget(store)
        }
    }

    fun testScansTruststoresWithoutATypedExtension() {
        val certificate = TestPki.certificate("radar.example.test", ca = true)
        for (name in listOf("cacerts", "client.truststore", ".keystore")) binaryFile(name, keystore(certificate))

        val report = RadarScanner(project, 30, emptyList()).scan(EmptyProgressIndicator())

        assertEquals(setOf("cacerts", "client.truststore", ".keystore"), report.findings.map { it.file.name }.toSet())
        assertTrue(report.findings.all { it.issue.kind == RadarKind.LOCKED_KEYSTORE })
    }

    fun testReportCountsUseTheSelectedThreshold() {
        val later = TestPki.certificate(
            "later.example.test",
            notBefore = Instant.now().minus(Duration.ofDays(300)),
            notAfter = Instant.now().plus(Duration.ofDays(75)),
            issuerCn = "Radar CA",
            issuerKey = TestPki.rsa(2048),
        )
        myFixture.addFileToProject("certs/later.pem", TestPki.pem("CERTIFICATE", later.encoded))

        val sixtyDays = RadarScanner(project, 60, emptyList()).scan(EmptyProgressIndicator())
        val ninetyDays = RadarScanner(project, 90, emptyList()).scan(EmptyProgressIndicator())

        assertEquals(60, sixtyDays.expiringDays)
        assertEquals(0, sixtyDays.count(RadarKind.EXPIRING))
        assertEquals(90, ninetyDays.expiringDays)
        assertEquals(1, ninetyDays.count(RadarKind.EXPIRING))
    }

    private fun keystore(cert: java.security.cert.X509Certificate): ByteArray {
        val ks = KeyStore.getInstance("PKCS12")
        ks.load(null, null)
        ks.setCertificateEntry("radar", cert)
        return ByteArrayOutputStream().also { ks.store(it, password) }.toByteArray()
    }

    private fun binaryFile(name: String, bytes: ByteArray): VirtualFile {
        val file = myFixture.addFileToProject(name, "").virtualFile
        WriteAction.runAndWait<Exception> { file.setBinaryContent(bytes) }
        return file
    }
}
