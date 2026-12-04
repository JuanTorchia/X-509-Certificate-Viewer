package com.architect.certviewer.remote

import com.architect.certviewer.TestPki
import com.architect.certviewer.ViewerEditorProvider
import com.architect.certviewer.bundle.BundleFindingCode
import com.architect.certviewer.bundle.PemBundleFiles
import com.intellij.openapi.vfs.VfsUtilCore
import com.intellij.testFramework.fixtures.BasePlatformTestCase

class FetchedChainViewerTest : BasePlatformTestCase() {
    private fun chain(trusted: Boolean, matches: Boolean): FetchedChain {
        val leaf = TestPki.certificate("api.example.test", issuerCn = "Viewer CA", serial = 2, sans = listOf("DNS:api.example.test"))
        val stray = TestPki.certificate("Unrelated CA", serial = 9, ca = true)
        return FetchedChain(
            target = HostTarget("api.example.test", 8443),
            serverName = "api.example.test",
            certificates = listOf(leaf, stray),
            protocol = "TLSv1.3",
            cipherSuite = "TLS_AES_128_GCM_SHA256",
            trust = if (trusted) TrustVerdict("JDK trust store", null) else TrustVerdict(null, "unable to find valid certification path"),
            hostname = HostnameVerdict("api.example.test", "DNS:api.example.test".takeIf { matches }, listOf("DNS:api.example.test")),
            proxy = null,
        )
    }

    fun testFetchedChainOpensReadOnlyInTheViewerWithBundleReview() {
        val fetched = chain(trusted = true, matches = true)
        val file = FetchedChains.file(fetched)

        assertEquals("api.example.test-8443.pem", file.name)
        assertFalse(file.isWritable)
        assertSame(fetched, file.getUserData(FetchedChainReport.KEY))
        assertTrue(ViewerEditorProvider().accept(project, file))
        val review = PemBundleFiles.review(file, VfsUtilCore.loadText(file))!!
        assertTrue(review.findings.any { it.code == BundleFindingCode.MISSING_ISSUER })
    }

    fun testReportListsConnectionTrustHostnameAndChain() {
        val ok = FetchedChainReport.lines(chain(trusted = true, matches = true))
        assertEquals(listOf(ReportStatus.INFO, ReportStatus.OK, ReportStatus.OK, ReportStatus.INFO), ok.map { it.status })
        assertEquals("Server name (SNI): api.example.test. TLSv1.3, TLS_AES_128_GCM_SHA256.", ok[0].text)
        assertEquals("Trusted: the chain validates against the JDK trust store.", ok[1].text)
        assertEquals("The server sent 2 certificates, shown below in the order received.", ok[3].text)

        val bad = FetchedChainReport.lines(chain(trusted = false, matches = false))
        assertEquals("Not trusted by the IDE or JDK trust store: unable to find valid certification path.", bad[1].text)
        assertEquals("Hostname api.example.test does not match the certificate's names: DNS:api.example.test.", bad[2].text)
    }
}
