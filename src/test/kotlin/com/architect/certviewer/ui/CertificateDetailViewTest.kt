package com.architect.certviewer.ui

import com.architect.certviewer.TestPki
import com.intellij.icons.AllIcons
import com.intellij.ide.browsers.BrowserLauncher
import com.intellij.ide.browsers.WebBrowser
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.project.Project
import com.intellij.testFramework.PlatformTestUtil
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import com.intellij.testFramework.replaceService
import com.intellij.ui.components.ActionLink
import com.intellij.ui.components.JBLabel
import com.intellij.util.ui.UIUtil
import java.io.File
import java.nio.file.Path
import java.security.cert.X509Certificate
import javax.accessibility.AccessibleRole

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

    fun testFooterLinksOpenTheIssueFormAndTheRepository() {
        val opened = mutableListOf<String>()
        ApplicationManager.getApplication().replaceService(BrowserLauncher::class.java, RecordingBrowser(opened), testRootDisposable)

        footerLinks(CertificateDetailView()).forEach { it.doClick() }

        assertEquals(listOf("$REPO/issues/new/choose", REPO), opened)
    }

    fun testFooterStaysInPlaceForEveryPage() {
        val view = CertificateDetailView()
        val links = footerLinks(view)
        listOf<() -> Unit>(
            { view.displayLoading() },
            { view.displayCertificates(listOf(leaf, root)) },
            { view.displayError("Unsupported file format or invalid certificate") },
        ).forEach { display ->
            display()
            PlatformTestUtil.dispatchAllInvocationEventsInIdeEventQueue()
            assertEquals(links, footerLinks(view))
        }
    }

    fun testFooterLinksAreAccessible() {
        footerLinks(CertificateDetailView()).forEach {
            assertTrue(it.isFocusable)
            assertEquals(AccessibleRole.HYPERLINK, it.accessibleContext.accessibleRole)
            assertEquals(it.text, it.accessibleContext.accessibleName)
            assertEquals(it.toolTipText, it.accessibleContext.accessibleDescription)
        }
    }

    // EditorCompositePanel, the parent of every file editor in the IDE, sends each Tab to the preferred component.
    fun testTabStaysInTheViewerInsteadOfFollowingTheEditorPanel() {
        val view = CertificateDetailView()

        assertTrue(view.content.isFocusCycleRoot)
        assertTrue(view.content.isFocusTraversalPolicySet)
        (footerLinks(view) + view.focusTarget).forEach { assertSame(view.content, it.focusCycleRootAncestor) }
    }

    private fun footerLinks(view: CertificateDetailView): List<ActionLink> {
        val links = UIUtil.findComponentsOfType(view.content, ActionLink::class.java).filter { it.text in FOOTER_LINKS }
        assertEquals(FOOTER_LINKS, links.map { it.text })
        return links
    }

    private class RecordingBrowser(private val opened: MutableList<String>) : BrowserLauncher() {
        override fun open(url: String) { opened += url }
        override fun browse(url: String, browser: WebBrowser?, project: Project?) { opened += url }
        override fun browse(file: File) = Unit
        override fun browse(file: Path) = Unit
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
        const val REPO = "https://github.com/JuanTorchia/X-509-Certificate-Viewer"
        val FOOTER_LINKS = listOf("Report a problem", "Star on GitHub")
        val TITLES = setOf("Main Certificate", "Issuer Certificate", "Certificate")
    }
}
