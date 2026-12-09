package com.architect.certviewer.tools

import com.architect.certviewer.TestPki
import com.architect.certviewer.model.CertificateDocument
import com.architect.certviewer.model.CertificateDocuments
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import java.time.Duration
import java.time.Instant

class CertificateToolsTest : BasePlatformTestCase() {
    fun testPemRoundTripsAndDropsDuplicates() {
        val leaf = TestPki.certificate("leaf.example.test", issuerCn = "Tools CA", serial = 2)
        val root = TestPki.certificate("Tools CA", ca = true)

        val pem = CertificateTools.toPem(listOf(leaf, root, leaf))

        val parsed = (CertificateDocuments.parse(pem.toByteArray()) as CertificateDocument.Certificates).certificates
        assertEquals(listOf(leaf, root), parsed)
        assertFalse(pem.contains("PRIVATE KEY"))
    }

    fun testFreeNameNeverOverwrites() {
        val taken = setOf("server.pem", "server-2.pem")
        assertEquals("server-3.pem", CertificateTools.freeName("server", "pem") { it in taken })
        assertEquals("client.pem", CertificateTools.freeName("client", "pem") { it in taken })
    }

    fun testCompareShowsWhatARenewalChanged() {
        val start = Instant.parse("2026-01-01T00:00:00Z")
        val old = TestPki.certificate("api.example.test", notBefore = start, notAfter = start.plus(Duration.ofDays(90)), serial = 1)
        val renewed = TestPki.certificate("api.example.test", notBefore = start.plus(Duration.ofDays(60)), notAfter = start.plus(Duration.ofDays(150)), serial = 2)

        val changed = CertificateTools.compare(old, renewed).filter { it.differs }.map { it.field }

        assertEquals(listOf("Serial", "Not Before", "Not After", "Renew Before", "SHA-256", "SHA-1"), changed)
    }

    fun testDnsNamesAcceptCommasSpacesAndNewLines() {
        assertEquals(listOf("a.test", "b.test", "c.test"), CertificateTools.dnsNames("a.test, b.test\nc.test a.test"))
    }
}
