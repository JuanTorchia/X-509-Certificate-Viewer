package com.architect.certviewer.tools

import com.intellij.notification.NotificationGroupManager
import com.intellij.notification.NotificationType
import com.architect.certviewer.X509ParserService
import com.architect.certviewer.rating.RatingPrompt
import com.architect.certviewer.settings.KeystoreFiles
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.command.WriteCommandAction
import com.intellij.openapi.fileChooser.FileChooser
import com.intellij.openapi.fileChooser.FileChooserDescriptorFactory
import com.intellij.openapi.fileEditor.OpenFileDescriptor
import com.intellij.openapi.progress.ProgressManager
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.project.guessProjectDir
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.vfs.VirtualFile

private const val TITLE = "CertView"

private fun notify(project: Project, message: String, type: NotificationType = NotificationType.INFORMATION) {
    NotificationGroupManager.getInstance().getNotificationGroup(RatingPrompt.NOTIFICATION_GROUP).createNotification(TITLE, message, type).notify(project)
}

/** Writes [bytes] as a new file in [directory], never overwriting an existing one. */
internal fun writeBeside(project: Project, directory: VirtualFile, baseName: String, extension: String, bytes: ByteArray, ownerOnly: Boolean = false): VirtualFile =
    WriteCommandAction.writeCommandAction(project).withName("CertView: Write $extension").compute<VirtualFile, Exception> {
        val name = CertificateTools.freeName(baseName, extension) { directory.findChild(it) != null }
        directory.createChildData(CertificateTools, name).also { file ->
            if (ownerOnly) file.fileSystem.getNioPath(file)?.let(OwnerOnlyFiles::restrict)
            file.setBinaryContent(bytes)
        }
    }

class ConvertToPemAction : DumbAwareAction() {
    override fun update(e: AnActionEvent) {
        val file = e.getData(CommonDataKeys.VIRTUAL_FILE)
        e.presentation.isEnabled = e.project != null && file != null && !file.isDirectory && (file.extension?.lowercase() in CONVERTIBLE || KeystoreFiles.isKeystore(file))
    }

    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val file = e.getData(CommonDataKeys.VIRTUAL_FILE) ?: return
        // An oversized file is reported by the loader below.
        if (file.length <= X509ParserService.MAX_KEYSTORE_BYTES && isPemText(file)) {
            Messages.showInfoMessage(project, "${file.name} is already PEM text.", TITLE)
            return
        }
        when (val result = CertificateSources.load(project, file)) {
            is LoadResult.Failed -> Messages.showErrorDialog(project, result.message, TITLE)
            is LoadResult.Loaded -> {
                val pem = writeBeside(project, file.parent, file.nameWithoutExtension.ifEmpty { file.name }, "pem", CertificateTools.toPem(result.certificates).toByteArray())
                OpenFileDescriptor(project, pem).navigate(true)
                val count = result.certificates.size
                notify(project, "Wrote $count ${if (count == 1) "certificate" else "certificates"} to ${pem.name}. Private keys are never exported.")
            }
        }
    }

    private fun isPemText(file: VirtualFile): Boolean {
        val content = file.contentsToByteArray()
        return KeystoreFiles.type(file, content) == null && content.firstOrNull() != 0x30.toByte()
    }

    private companion object {
        val CONVERTIBLE = setOf("der", "crt", "cer", "cert", "p7b", "p7c")
    }
}

class GenerateSelfSignedAction : DumbAwareAction() {
    override fun update(e: AnActionEvent) {
        e.presentation.isEnabled = e.project != null
    }

    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val selected = e.getData(CommonDataKeys.VIRTUAL_FILE)
        val directory = when {
            selected == null -> project.guessProjectDir()
            selected.isDirectory -> selected
            else -> selected.parent
        } ?: return
        val dialog = GenerateCertificateDialog(project, directory)
        if (!dialog.showAndGet()) return
        val request = dialog.request()
        try {
            val (certificate, pkcs12) = ProgressManager.getInstance().runProcessWithProgressSynchronously<Pair<java.security.cert.X509Certificate, ByteArray>, Exception>({
                val keyPair = request.key.generate()
                val certificate = SelfSignedCertificates.create(keyPair, request.key, request.commonName, request.dnsNames, request.validityDays)
                certificate to SelfSignedCertificates.pkcs12(keyPair, certificate, request.alias, request.password)
            }, "Generating ${request.key.label} key and certificate", false, project)
            val store = writeBeside(project, directory, request.baseName, "p12", pkcs12, ownerOnly = true)
            val pem = writeBeside(project, directory, store.nameWithoutExtension, "pem", CertificateTools.toPem(listOf(certificate)).toByteArray())
            OpenFileDescriptor(project, pem).navigate(true)
            notify(project, "Wrote ${store.name} (private key and certificate, password protected) and ${pem.name} (certificate only) in ${directory.presentableUrl}.")
        } finally {
            request.password.fill('\u0000')
        }
    }
}

class CompareCertificatesAction : DumbAwareAction() {
    override fun update(e: AnActionEvent) {
        e.presentation.isEnabled = e.project != null
    }

    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val selected = e.getData(CommonDataKeys.VIRTUAL_FILE_ARRAY).orEmpty().filter { !it.isDirectory }
        val files = when {
            selected.size == 2 -> selected
            else -> {
                val descriptor = FileChooserDescriptorFactory.createMultipleFilesNoJarsDescriptor().withTitle("Choose Two Certificate Files")
                FileChooser.chooseFiles(descriptor, project, selected.firstOrNull()?.parent ?: project.guessProjectDir()).toList()
            }
        }
        if (files.isEmpty()) return
        if (files.size != 2) {
            Messages.showErrorDialog(project, "Select exactly two certificate files to compare.", TITLE)
            return
        }
        val certificates = files.map { file ->
            when (val result = CertificateSources.load(project, file)) {
                is LoadResult.Failed -> return Messages.showErrorDialog(project, result.message, TITLE)
                // A chain file is compared by its first certificate, the leaf in a well-ordered bundle.
                is LoadResult.Loaded -> result.certificates.first()
            }
        }
        CompareCertificatesDialog(project, files[0].name, files[1].name, CertificateTools.compare(certificates[0], certificates[1])).show()
    }
}
