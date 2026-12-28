package com.architect.certviewer.ui

import com.architect.certviewer.TestPki
import com.intellij.icons.AllIcons
import com.intellij.testFramework.PlatformTestUtil
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import com.intellij.ui.components.JBLabel
import com.intellij.util.ui.UIUtil
import java.security.cert.X509Certificate

class CertificateDetailViewTest : BasePlatformTestCase() {
    private val rootKey = TestPki.ec()
    private val root = TestPki.certificate("Root", key = rootKey, ca = true)
    private val leaf = TestPki.certificate("leaf.example", issuerCn = "Root", issuerKey = rootKey)
    private val otherRoot = TestPki.certificate("Other Root", key = TestPki.ec(), ca = true)

    fun testChainCardsAreConnected() {
        assertEquals(listOf("Main Certificate", ARROW, "Issuer Certificate"), cards(leaf, root))
    }

    fun testBundleCardsAreIndependent() {
        assertEquals(listOf("Certificate", "Certificate"), cards(root, otherRoot))
    }

    fun testMixedFileConnectsOnlyTheChain() {
        assertEquals(listOf("Main Certificate", ARROW, "Issuer Certificate", "Certificate"), cards(leaf, root, otherRoot))
    }

    private fun cards(vararg certificates: X509Certificate): List<String> {
        val view = CertificateDetailView()
        view.displayCertificates(certificates.toList())
        PlatformTestUtil.dispatchAllInvocationEventsInIdeEventQueue()
        return UIUtil.findComponentsOfType(view.content, JBLabel::class.java).mapNotNull {
            if (it.icon === AllIcons.General.ArrowDown) ARROW else it.text?.takeIf { text -> text in TITLES }
        }
    }

    private companion object {
        const val ARROW = "arrow"
        val TITLES = setOf("Main Certificate", "Issuer Certificate", "Certificate")
    }
}
