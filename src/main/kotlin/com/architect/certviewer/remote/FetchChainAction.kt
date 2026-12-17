package com.architect.certviewer.remote

import com.architect.certviewer.PemFileType
import com.architect.certviewer.rating.RatingPrompt
import com.architect.certviewer.tools.CertificateTools
import com.intellij.ide.util.PropertiesComponent
import com.intellij.notification.NotificationGroupManager
import com.intellij.notification.NotificationType
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.command.WriteCommandAction
import com.intellij.openapi.diagnostic.thisLogger
import com.intellij.openapi.fileChooser.FileChooserFactory
import com.intellij.openapi.fileChooser.FileSaverDescriptor
import com.intellij.openapi.fileEditor.OpenFileDescriptor
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.progress.Task
import com.intellij.openapi.progress.util.ProgressIndicatorUtils
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.project.guessProjectDir
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.ui.ValidationInfo
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.testFramework.LightVirtualFile
import com.intellij.ui.components.JBTextField
import com.intellij.util.net.ssl.CertificateManager
import com.intellij.util.net.ssl.ConfirmingTrustManager
import com.intellij.util.ui.FormBuilder
import com.intellij.util.ui.JBUI
import java.net.Proxy
import java.net.ProxySelector
import java.net.URI
import java.security.KeyStore
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import javax.swing.JComponent

private const val TITLE = "Fetch Certificate Chain"

class FetchChainAction : DumbAwareAction() {
    override fun update(e: AnActionEvent) {
        e.presentation.isEnabled = e.project != null
    }

    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val dialog = FetchChainDialog(project)
        if (!dialog.showAndGet()) return
        val target = HostTarget.parse(dialog.hostText)
        val serverName = dialog.serverNameText.ifEmpty { null }
        PropertiesComponent.getInstance().setValue(LAST_HOST, dialog.hostText)

        object : Task.Backgroundable(project, "Fetching certificate chain from ${target.display}", true) {
            private var result: Result<FetchedChain>? = null

            override fun run(indicator: ProgressIndicator) {
                indicator.isIndeterminate = true
                val proxy = FetchedChains.proxyFor(target)
                indicator.text2 = if (proxy.type() == Proxy.Type.DIRECT) "Connecting to ${target.display}" else "Connecting through ${proxy.address()}"
                // The socket blocks; wait on a pooled thread so Cancel returns at once. The timeout ends the fetch itself.
                val future = ApplicationManager.getApplication().executeOnPooledThread<Result<FetchedChain>> {
                    runCatching { TlsChainFetcher.fetch(target, serverName, FetchedChains.trustSources(), proxy) }
                }
                result = ProgressIndicatorUtils.awaitWithCheckCanceled(future, indicator)
            }

            override fun onSuccess() {
                val outcome = result ?: return
                outcome.fold(
                    onSuccess = { FetchedChains.open(project, it) },
                    onFailure = { error ->
                        if (error !is FetchException) thisLogger().warn("Fetching ${target.display} failed", error)
                        Messages.showErrorDialog(project, error.message ?: error.javaClass.simpleName, TITLE)
                    },
                )
            }
        }.queue()
    }

    private companion object {
        const val LAST_HOST = "com.architect.certviewer.fetchChain.lastHost"
    }

    private class FetchChainDialog(project: Project) : DialogWrapper(project, true) {
        private val host = JBTextField(PropertiesComponent.getInstance().getValue(LAST_HOST, ""))
        private val serverName = JBTextField()

        val hostText: String get() = host.text.trim()
        val serverNameText: String get() = serverName.text.trim()

        init {
            title = TITLE
            init()
        }

        override fun createCenterPanel(): JComponent = FormBuilder.createFormBuilder()
            .addLabeledComponent("Host[:port]:", host)
            .addTooltip("For example example.com, example.com:8443 or [2001:db8::1]:443. The port defaults to 443.")
            .addLabeledComponent("Server name (SNI):", serverName)
            .addTooltip("Optional. Defaults to the host; set it to reach a virtual host behind an IP address or load balancer.")
            .panel.apply { preferredSize = JBUI.size(480, preferredSize.height) }

        override fun getPreferredFocusedComponent(): JComponent = host

        override fun doValidate(): ValidationInfo? {
            try {
                HostTarget.parse(host.text)
            } catch (e: IllegalArgumentException) {
                return ValidationInfo(e.message ?: "Invalid host", host)
            }
            val sni = serverNameText
            if (sni.isNotEmpty() && (HostTarget.isIpLiteral(sni) || runCatching { HostTarget.parse(sni) }.getOrNull()?.host != sni.removeSuffix("."))) {
                return ValidationInfo("The server name must be a DNS name, without port", serverName)
            }
            return null
        }
    }
}

/** Opening, saving and the IDE environment (trust stores, proxy) of fetched chains. */
object FetchedChains {
    fun open(project: Project, chain: FetchedChain) {
        OpenFileDescriptor(project, file(chain)).navigate(true)
    }

    /** A read-only in-memory PEM file that opens in the certificate viewer with the connection report. */
    fun file(chain: FetchedChain): LightVirtualFile =
        LightVirtualFile("${chain.target.fileBaseName}.pem", PemFileType, CertificateTools.toPem(chain.certificates)).apply {
            isWritable = false
            putUserData(FetchedChainReport.KEY, chain)
        }

    fun saveAsPem(project: Project, file: VirtualFile) {
        val descriptor = FileSaverDescriptor("Save Certificate Chain as PEM", "Write the fetched certificates to a PEM file", "pem")
        val wrapper = FileChooserFactory.getInstance().createSaveFileDialog(descriptor, project).save(project.guessProjectDir(), file.name) ?: return
        val bytes = file.contentsToByteArray()
        val written = WriteCommandAction.writeCommandAction(project).withName("Save Certificate Chain").compute<VirtualFile?, Exception> {
            wrapper.getVirtualFile(true)?.also { it.setBinaryContent(bytes) }
        } ?: return Messages.showErrorDialog(project, "Could not write ${wrapper.file.path}.", TITLE)
        NotificationGroupManager.getInstance().getNotificationGroup(RatingPrompt.NOTIFICATION_GROUP)
            .createNotification("CertView", "Saved the certificate chain to ${written.presentableUrl}.", NotificationType.INFORMATION)
            .notify(project)
    }

    /**
     * The IDE's trust manager first (operating system, JDK and certificates accepted in Settings | Tools | Server
     * Certificates), then the JDK `cacerts`. The IDE check never asks the user to accept a certificate.
     */
    fun trustSources(): List<TrustSource> = listOf(
        TrustSource("IDE trust store") { chain, authType ->
            CertificateManager.getInstance().trustManager.checkServerTrusted(
                chain,
                authType,
                ConfirmingTrustManager.CertificateConfirmationParameters.doNotAskConfirmation(),
            )
        },
        TrustSource("JDK trust store", jdkTrustManager()),
    )

    fun jdkTrustManager(): X509TrustManager = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm())
        .apply { init(null as KeyStore?) }
        .trustManagers.filterIsInstance<X509TrustManager>().first()

    /** The IDE installs its HTTP proxy settings as the default [ProxySelector]. */
    fun proxyFor(target: HostTarget): Proxy = runCatching {
        val host = if (':' in target.host) "[${target.host}]" else target.asciiHost
        ProxySelector.getDefault()?.select(URI("https://$host:${target.port}"))?.firstOrNull { it.type() != Proxy.Type.DIRECT }
    }.getOrNull() ?: Proxy.NO_PROXY
}
