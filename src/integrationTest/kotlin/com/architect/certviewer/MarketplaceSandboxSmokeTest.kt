package com.architect.certviewer

import com.intellij.driver.sdk.FileEditorManager
import com.intellij.driver.sdk.findFile
import com.intellij.driver.sdk.getOpenProjects
import com.intellij.driver.sdk.singleProject
import com.intellij.driver.model.LockSemantics
import com.intellij.driver.model.OnDispatcher
import com.intellij.ide.starter.driver.engine.runIdeWithDriver
import com.intellij.ide.starter.ide.IDETestContext
import com.intellij.ide.starter.ide.IdeProductProvider
import com.intellij.ide.starter.models.TestCase
import com.intellij.ide.starter.plugins.PluginConfigurator
import com.intellij.ide.starter.project.LocalProjectInfo
import com.intellij.ide.starter.runner.Starter
import com.intellij.driver.sdk.ui.ui
import com.intellij.driver.sdk.ui.UiRobot
import com.intellij.driver.client.Remote
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import java.math.BigInteger
import java.nio.file.Files
import java.security.KeyPairGenerator
import java.util.Base64
import java.util.Date
import kotlin.io.path.createDirectories
import java.nio.file.Path
import kotlin.io.path.writeText

class MarketplaceSandboxSmokeTest {

    @Test
    fun opensPemFixtureWithCertificateViewerFirstAndTextTab(@TempDir projectDir: Path) {
        val pluginPath = System.getProperty("path.to.build.plugin")
            ?: error("Missing path.to.build.plugin system property")
        projectDir.resolve("demo-certificate.pem").writeText(DEMO_CERTIFICATE_PEM)

        Starter.newContext(
            testName = "certificateFixtureViewer",
            testCase = TestCase(
                IdeProductProvider.IU,
                projectInfo = LocalProjectInfo(projectDir),
            ).withVersion("2026.1.3"),
        ).apply {
            keepTrialTabClosed()
            PluginConfigurator(this).installPluginFromPath(Path.of(pluginPath))
        }.runIdeWithDriver(configure = {
            withVMOptions { addSystemProperty("ide.browser.jcef.sandbox.enable", false) }
        }).useDriverAndCloseIde {
            val projectOpenDeadline = System.currentTimeMillis() + 60_000
            while (getOpenProjects().isEmpty() && System.currentTimeMillis() < projectOpenDeadline) {
                Thread.sleep(1_000)
            }
            if (getOpenProjects().isEmpty()) {
                error("Timed out waiting for IntelliJ to open the sandbox test project")
            }

            withContext(OnDispatcher.EDT, LockSemantics.NO_LOCK) {
                val project = singleProject()
                val certificateFile = findFile("demo-certificate.pem", project)
                    ?: error("Fixture file was not found in the opened test project")
                val editorManager = service(FileEditorManager::class, project)

                val openedEditors = editorManager.openFile(certificateFile, true, true)

                assertEquals(certificateFile.getPath(), editorManager.getCurrentFile().getPath())
                assertEquals(2, openedEditors.size, "PEM files should open in the certificate viewer plus a Text tab")
                assertTrue(openedEditors.all { it.getFile().getPath() == certificateFile.getPath() })
                assertNull(editorManager.getSelectedTextEditor(), "The certificate viewer, not the Text tab, must be selected first")
            }

            val uiRobot = ui
            uiRobot.x { byVisibleText("Certificate Analysis") }
            uiRobot.x { byVisibleText("Main Certificate") }
            uiRobot.x { byVisibleText("Subject") }
            uiRobot.x { byVisibleText("Issuer") }
            uiRobot.x { byVisibleText("Serial") }
            uiRobot.x { byVisibleText("SHA-256") }
            uiRobot.x { byVisibleText("CN=Test Certificate,O=Certificate Viewer,C=US") }
            assertTrue(
                uiRobot.xx { byVisibleText("Error loading certificate") }.list().isEmpty(),
                "The certificate viewer must render the fixture without an error state",
            )
        }
    }

    @Test
    fun showsBundleReviewBannerAndReordersChain(@TempDir projectDir: Path) {
        val pluginPath = System.getProperty("path.to.build.plugin")
            ?: error("Missing path.to.build.plugin system property")
        val chain = projectDir.resolve("unordered-chain.pem")
        Files.copy(Path.of("src/test/resources/bundles/unordered-chain.pem"), chain)

        Starter.newContext(
            testName = "bundleReviewBanner",
            testCase = TestCase(
                IdeProductProvider.IU,
                projectInfo = LocalProjectInfo(projectDir),
            ).withVersion("2026.1.3"),
        ).apply {
            keepTrialTabClosed()
            PluginConfigurator(this).installPluginFromPath(Path.of(pluginPath))
        }.runIdeWithDriver(configure = {
            withVMOptions { addSystemProperty("ide.browser.jcef.sandbox.enable", false) }
        }).useDriverAndCloseIde {
            val projectOpenDeadline = System.currentTimeMillis() + 60_000
            while (getOpenProjects().isEmpty() && System.currentTimeMillis() < projectOpenDeadline) {
                Thread.sleep(1_000)
            }
            if (getOpenProjects().isEmpty()) {
                error("Timed out waiting for IntelliJ to open the sandbox test project")
            }

            withContext(OnDispatcher.EDT, LockSemantics.NO_LOCK) {
                val project = singleProject()
                val file = findFile("unordered-chain.pem", project) ?: error("Chain fixture was not found in the test project")
                service(FileEditorManager::class, project).openFile(file, true, true)
            }

            val uiRobot = ui
            uiRobot.x { byVisibleText("PEM bundle review") }
            pressUntil(uiRobot, "Reorder chain", "the reordered chain") { uiRobot.xx { byVisibleText("PEM bundle review") }.list().isEmpty() }
            assertTrue(
                uiRobot.xx { byVisibleText("PEM bundle review") }.list().isEmpty(),
                "Reordering the chain must clear the bundle review banner",
            )
            uiRobot.x { byVisibleText("Certificate Analysis") }
        }
    }

    @Test
    fun opensCertificateSavedAsTxtWithAsn1View(@TempDir projectDir: Path) {
        val pluginPath = System.getProperty("path.to.build.plugin")
            ?: error("Missing path.to.build.plugin system property")
        projectDir.resolve("exported-certificate.txt").writeText("Exported from the portal:\n$DEMO_CERTIFICATE_PEM\n")

        Starter.newContext(
            testName = "certificateByContent",
            testCase = TestCase(
                IdeProductProvider.IU,
                projectInfo = LocalProjectInfo(projectDir),
            ).withVersion("2026.1.3"),
        ).apply {
            keepTrialTabClosed()
            PluginConfigurator(this).installPluginFromPath(Path.of(pluginPath))
        }.runIdeWithDriver(configure = {
            withVMOptions { addSystemProperty("ide.browser.jcef.sandbox.enable", false) }
        }).useDriverAndCloseIde {
            val projectOpenDeadline = System.currentTimeMillis() + 60_000
            while (getOpenProjects().isEmpty() && System.currentTimeMillis() < projectOpenDeadline) {
                Thread.sleep(1_000)
            }
            if (getOpenProjects().isEmpty()) {
                error("Timed out waiting for IntelliJ to open the sandbox test project")
            }

            withContext(OnDispatcher.EDT, LockSemantics.NO_LOCK) {
                val project = singleProject()
                val file = findFile("exported-certificate.txt", project) ?: error("Fixture was not found in the test project")
                val openedEditors = service(FileEditorManager::class, project).openFile(file, true, true)
                assertEquals(2, openedEditors.size, "A certificate saved as .txt should open in the viewer plus its Text tab")
            }

            val uiRobot = ui
            uiRobot.x { byVisibleText("Certificate Analysis") }
            uiRobot.x { byVisibleText("Not After") }
            uiRobot.x { byVisibleText("Public Key") }
            assertTrue(
                uiRobot.xx { byVisibleText("Error loading certificate") }.list().isEmpty(),
                "The viewer must render the .txt certificate without an error state",
            )
            val treeCountBeforeExpansion = uiRobot.xx { byType("com.intellij.ui.treeStructure.Tree") }.list().size
            val asn1Toggle = uiRobot.x { byVisibleText("Show ASN.1 structure") }
            asn1Toggle.driver.withContext(OnDispatcher.EDT, LockSemantics.NO_LOCK) {
                cast(asn1Toggle.component, AbstractButtonRef::class).doClick()
            }
            waitUntil(30_000, "the expanded ASN.1 view") {
                uiRobot.xx { byType("com.intellij.ui.treeStructure.Tree") }.list().size > treeCountBeforeExpansion
            }
        }
    }

    // The viewer can re-render right after it first appears (the Text tab's document loading), leaving a found
    // component detached. Press one current match per attempt on the EDT, without robot mouse events that can land
    // on a re-laid-out component. Pressing every duplicate match can toggle the same action open and closed again.
    private fun pressUntil(uiRobot: UiRobot, text: String, what: String, done: () -> Boolean) {
        waitUntil(60_000, what) {
            done() || run {
                uiRobot.xx { byVisibleText(text) }.list().firstOrNull()?.let { link ->
                    link.driver.withContext(OnDispatcher.EDT, LockSemantics.NO_LOCK) { cast(link.component, AbstractButtonRef::class).doClick() }
                }
                val settled = System.currentTimeMillis() + 10_000
                while (!done() && System.currentTimeMillis() < settled) Thread.sleep(500)
                done()
            }
        }
    }

    @Test
    fun certificateRadarReportsAnExpiredCertificateOnProjectOpen(@TempDir projectDir: Path) {
        val pluginPath = System.getProperty("path.to.build.plugin")
            ?: error("Missing path.to.build.plugin system property")
        projectDir.resolve("certs").createDirectories().resolve("expired.pem").writeText(expiredCertificatePem())

        Starter.newContext(
            testName = "certificateRadar",
            testCase = TestCase(
                IdeProductProvider.IU,
                projectInfo = LocalProjectInfo(projectDir),
            ).withVersion("2026.1.3"),
        ).apply {
            keepTrialTabClosed()
            PluginConfigurator(this).installPluginFromPath(Path.of(pluginPath))
        }.runIdeWithDriver(configure = {
            withVMOptions { addSystemProperty("ide.browser.jcef.sandbox.enable", false) }
        }).useDriverAndCloseIde {
            val uiRobot = ui
            waitUntil(120_000, "the Certificate Radar notification") { uiRobot.xx { byVisibleText("Show findings") }.list().isNotEmpty() }
            uiRobot.x { byVisibleText("Show findings") }.click()
            waitUntil(30_000, "the Radar findings") {
                uiRobot.xx("//div[contains(@visible_text, '1 finding in 1 certificate files')]").list().isNotEmpty()
            }
        }
    }

    @Test
    fun loadsAndRendersCertificatesWithTerminalPluginDisabled(@TempDir projectDir: Path) {
        val pluginPath = System.getProperty("path.to.build.plugin")
            ?: error("Missing path.to.build.plugin system property")
        projectDir.resolve("demo-certificate.pem").writeText(DEMO_CERTIFICATE_PEM)

        Starter.newContext(
            testName = "withoutTerminalPlugin",
            testCase = TestCase(
                IdeProductProvider.IU,
                projectInfo = LocalProjectInfo(projectDir),
            ).withVersion("2026.1.3"),
        ).apply {
            keepTrialTabClosed()
            PluginConfigurator(this)
                .installPluginFromPath(Path.of(pluginPath))
                .disablePlugins("org.jetbrains.plugins.terminal")
        }.runIdeWithDriver(configure = {
            withVMOptions { addSystemProperty("ide.browser.jcef.sandbox.enable", false) }
        }).useDriverAndCloseIde {
            val projectOpenDeadline = System.currentTimeMillis() + 60_000
            while (getOpenProjects().isEmpty() && System.currentTimeMillis() < projectOpenDeadline) {
                Thread.sleep(1_000)
            }
            if (getOpenProjects().isEmpty()) {
                error("Timed out waiting for IntelliJ to open the sandbox test project")
            }

            withContext(OnDispatcher.EDT, LockSemantics.NO_LOCK) {
                val project = singleProject()
                val file = findFile("demo-certificate.pem", project) ?: error("Fixture was not found in the test project")
                service(FileEditorManager::class, project).openFile(file, true, true)
            }

            val uiRobot = ui
            uiRobot.x { byVisibleText("Certificate Analysis") }
            uiRobot.x { byVisibleText("CN=Test Certificate,O=Certificate Viewer,C=US") }
        }
    }

    // A fresh IntelliJ IDEA profile starts a trial and opens a "Trial" editor tab at an unpredictable moment, hiding
    // the certificate viewer between two lookups. The IDE opens it once per version, so mark it as already shown.
    private fun IDETestContext.keepTrialTabClosed() {
        val ideVersion = testCase.ideInfo.version.split('.').take(2).joinToString(".")
        paths.configDir.resolve("options").createDirectories().resolve("other.xml").writeText(
            """
            <application>
              <component name="PropertyService"><![CDATA[{
              "keyToStringList": {
                "trial.active.editor.tab.shown.versions": ["IU-$ideVersion"]
              }
            }]]></component>
            </application>
            """.trimIndent(),
        )
    }

    private fun waitUntil(timeoutMillis: Long, what: String, condition: () -> Boolean) {
        val deadline = System.currentTimeMillis() + timeoutMillis
        while (!condition()) {
            if (System.currentTimeMillis() > deadline) error("Timed out waiting for $what")
            Thread.sleep(1_000)
        }
    }

    private fun expiredCertificatePem(): String {
        val key = KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
        val now = System.currentTimeMillis()
        val day = 24L * 60 * 60 * 1000
        val holder = JcaX509v3CertificateBuilder(
            X500Name("CN=CertView Root"),
            BigInteger.ONE,
            Date(now - 400 * day),
            Date(now - 5 * day),
            X500Name("CN=expired.example.test"),
            key.public,
        ).addExtension(Extension.basicConstraints, true, BasicConstraints(true))
            .build(JcaContentSignerBuilder("SHA256withRSA").build(key.private))
        return "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(holder.encoded) + "\n-----END CERTIFICATE-----\n"
    }

    private companion object {
        private val DEMO_CERTIFICATE_PEM = """
            -----BEGIN CERTIFICATE-----
            MIIDLTCCAhWgAwIBAgIIWyOIWD0B5G4wDQYJKoZIhvcNAQELBQAwRTELMAkGA1UE
            BhMCVVMxGzAZBgNVBAoTEkNlcnRpZmljYXRlIFZpZXdlcjEZMBcGA1UEAxMQVGVz
            dCBDZXJ0aWZpY2F0ZTAeFw0yNjA3MDIxNjQzNDhaFw0yNzA3MDIxNjQzNDhaMEUx
            CzAJBgNVBAYTAlVTMRswGQYDVQQKExJDZXJ0aWZpY2F0ZSBWaWV3ZXIxGTAXBgNV
            BAMTEFRlc3QgQ2VydGlmaWNhdGUwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEK
            AoIBAQCE7Fy9ORmi9KLjCcmFORfWk8mIbHEBFfIwt+L5HymS0y1xYaDY/gifK1Cw
            mCaDiLjPqScuskwE8j+SpaVZn9lQ2/MI/estGfTQSsf3np37ZlcrLsBvROsMpw1T
            gOm/jwj4V31bjvnb0a04L9JnwylWOTbwqRHSy8wQum/gtX2kmSVJS3VgSPUEIsSZ
            PbTUzsB7sbvpWSefZ23trzhlbBqo9ONUYCAdZrxLgFURe/H5EK/HNbHaskf0DGKo
            EZKflfuvKtvlrqgA4DzgRvVILgn2lEqS6eklnuNKVTr89PDGK8U+irUD/fxq+ctD
            0jP3iLvjCBh+28emR6JBCqsN/9yhAgMBAAGjITAfMB0GA1UdDgQWBBSUvLRFy7Ik
            xfn71QMq4KFnyrrxOzANBgkqhkiG9w0BAQsFAAOCAQEACGo5HDd7n9xkkVUJI+UL
            1Yb8NDNIbV/uwkL12tL9qB655Azrq6ocXvIQEr7hRvCvG2aVMGaQanWZFEgEfG3L
            So3QHMlVa21ZQ70Rju1B2GKJoLPx6ijX5jLy9cajGE/zCT+UZTUsISLBBETdYeYW
            +ANbzkpgiQSbjMwT3SDwaFn+Q1bFnbd+3iDemisedi0PZo0XMzstkCZNU09VtgRa
            A6X6SiCh7fJXtoJ1svyBWf1OI7o/AY/jBeUp7AvI2T4h/FZQrps0qv3kYDroyUS4
            NzGLqB3rMkeu5/ih5w5w4npkclqhm4o2kf1gC9R4DpjvBhSwDFB5capNFfzy8M7o
            ZA==
            -----END CERTIFICATE-----
        """.trimIndent()
    }
}

@Remote("javax.swing.AbstractButton")
interface AbstractButtonRef {
    fun doClick()
}
