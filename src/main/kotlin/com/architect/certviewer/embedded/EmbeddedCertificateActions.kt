package com.architect.certviewer.embedded

import com.architect.certviewer.PemFileType
import com.architect.certviewer.X509ParserService
import com.architect.certviewer.model.Validity
import com.architect.certviewer.model.readableName
import com.architect.certviewer.tools.CertificateTools
import com.intellij.codeInsight.daemon.LineMarkerInfo
import com.intellij.codeInsight.daemon.LineMarkerProviderDescriptor
import com.intellij.icons.AllIcons
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.components.service
import com.intellij.openapi.editor.markup.GutterIconRenderer
import com.intellij.openapi.fileEditor.OpenFileDescriptor
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.util.TextRange
import com.intellij.openapi.util.text.StringUtil
import com.intellij.psi.PsiElement
import com.intellij.psi.PsiFile
import com.intellij.psi.util.CachedValueProvider
import com.intellij.psi.util.CachedValuesManager
import com.intellij.testFramework.LightVirtualFile
import java.security.cert.X509Certificate

/** Opens certificates as a read-only in-memory PEM file in the certificate viewer; nothing is written to disk. */
object EmbeddedCertificateViewer {
    fun file(certificates: List<X509Certificate>): LightVirtualFile =
        LightVirtualFile("${fileBaseName(certificates.first())}.pem", PemFileType, CertificateTools.toPem(certificates)).apply { isWritable = false }

    fun open(project: Project, certificates: List<X509Certificate>) {
        OpenFileDescriptor(project, file(certificates)).navigate(true)
    }

    private fun fileBaseName(cert: X509Certificate): String =
        Validity.label(cert).replace(Regex("[^A-Za-z0-9._-]+"), "-").trim('-').take(60).ifEmpty { "certificate" }
}

/**
 * Gutter icon on certificates embedded in any file (Kubernetes Secrets, Helm values, kubeconfig, Traefik acme.json,
 * SAML metadata, JWKS, PEM blocks): the tooltip summarises them and a click opens them in the viewer.
 */
class EmbeddedCertificateLineMarkerProvider : LineMarkerProviderDescriptor() {
    override fun getName(): String = "Embedded certificates"

    override fun getIcon() = AllIcons.Nodes.SecurityRole

    override fun getLineMarkerInfo(element: PsiElement): LineMarkerInfo<*>? = null

    override fun collectSlowLineMarkers(elements: List<PsiElement>, result: MutableCollection<in LineMarkerInfo<*>>) {
        val file = elements.firstOrNull()?.containingFile ?: return
        val spans = spans(file)
        if (spans.isEmpty()) return
        val inPass = elements.toHashSet()
        for (span in spans) {
            val leaf = file.findElementAt(span.start)?.takeIf { it in inPass } ?: continue
            result += LineMarkerInfo(
                leaf,
                TextRange(span.start, span.end),
                icon,
                { tooltip(span.certificates) },
                { _, element -> EmbeddedCertificateViewer.open(element.project, span.certificates) },
                GutterIconRenderer.Alignment.LEFT,
                { "Inspect certificate" },
            )
        }
    }

    private fun spans(file: PsiFile): List<EmbeddedSpan> = CachedValuesManager.getCachedValue(file) {
        CachedValueProvider.Result.create(EmbeddedCertificates.find(file.viewProvider.contents), file)
    }

    private fun tooltip(certificates: List<X509Certificate>): String = certificates.joinToString("<hr>", "<html>", "<br>Click to open in the CertView viewer.</html>") { cert ->
        val sans = service<X509ParserService>().getSubjectAlternativeNames(cert).joinToString()
        listOfNotNull(
            "<b>${StringUtil.escapeXmlEntities(Validity.label(cert))}</b>",
            "Subject: ${StringUtil.escapeXmlEntities(cert.subjectX500Principal.readableName)}",
            "Issuer: ${StringUtil.escapeXmlEntities(cert.issuerX500Principal.readableName)}",
            "Valid: ${Validity.date(cert.notBefore.toInstant())} to ${Validity.date(cert.notAfter.toInstant())}",
            sans.takeIf(String::isNotEmpty)?.let { "SANs: ${StringUtil.escapeXmlEntities(it)}" },
            "SHA-256: ${service<X509ParserService>().getFingerprint(cert, "SHA-256")}",
        ).joinToString("<br>")
    }
}

/** Editor | Inspect Selection as Certificate: decodes PEM, base64 DER or base64 PEM in the selection, never private keys. */
class InspectSelectionAction : DumbAwareAction() {
    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun update(e: AnActionEvent) {
        e.presentation.isEnabledAndVisible = e.project != null && e.getData(CommonDataKeys.EDITOR)?.selectionModel?.hasSelection() == true
    }

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val text = e.getData(CommonDataKeys.EDITOR)?.selectionModel?.selectedText ?: return
        val certificates = EmbeddedCertificates.decode(text)
        if (certificates.isEmpty()) {
            Messages.showInfoMessage(project, "The selection holds no X.509 certificate (PEM, base64 DER or base64 PEM). Private keys are never decoded.", "Inspect Selection as Certificate")
            return
        }
        EmbeddedCertificateViewer.open(project, certificates)
    }
}
