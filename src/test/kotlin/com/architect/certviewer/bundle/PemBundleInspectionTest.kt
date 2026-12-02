package com.architect.certviewer.bundle

import com.intellij.codeInsight.daemon.impl.HighlightInfo
import com.intellij.lang.annotation.HighlightSeverity
import com.intellij.testFramework.fixtures.BasePlatformTestCase

class PemBundleInspectionTest : BasePlatformTestCase() {

    override fun setUp() {
        super.setUp()
        myFixture.enableInspections(PemBundleInspection())
    }

    fun testOutOfOrderChainIsHighlightedAndQuickFixReordersIt() {
        val text = BundleKeyFixtures.intermediate + BundleKeyFixtures.leaf
        myFixture.configureByText("chain.pem", text)

        val warning = bundleHighlights().single()
        assertEquals(HighlightSeverity.WARNING, warning.severity)
        assertTrue(warning.description, warning.description.startsWith("Certificate chain is out of order"))

        myFixture.checkPreviewAndLaunchAction(myFixture.findSingleIntention("Reorder certificate chain"))

        assertEquals(BundleKeyFixtures.leaf + BundleKeyFixtures.intermediate, myFixture.editor.document.text)
        assertEmpty(bundleHighlights())
    }

    fun testCrtFileIsCheckedAgainstSiblingKey() {
        myFixture.addFileToProject("server.key", BundleKeyFixtures.pkcs8(BundleKeyFixtures.rsa()))
        myFixture.configureByText("server.crt", BundleKeyFixtures.leaf)

        val error = bundleHighlights().single()

        assertEquals(HighlightSeverity.ERROR, error.severity)
        assertTrue(error.description, error.description.startsWith("Private key in server.key does not match"))
    }

    fun testEncryptedKeyIsReportedAsWeakWarning() {
        myFixture.configureByText("bundle.pem", BundleKeyFixtures.leaf + BundleKeyFixtures.intermediate + BundleKeyFixtures.encryptedPkcs8(BundleKeyFixtures.leafKey))

        assertEquals(HighlightSeverity.WEAK_WARNING, bundleHighlights().single().severity)
    }

    fun testPlainTextFilesAreNotReviewed() {
        myFixture.configureByText("notes.txt", BundleKeyFixtures.intermediate + BundleKeyFixtures.leaf)

        assertEmpty(bundleHighlights())
    }

    private fun bundleHighlights(): List<HighlightInfo> =
        myFixture.doHighlighting().filter { it.inspectionToolId == PemBundleInspection.SHORT_NAME }
}
