package com.architect.certviewer.ca

import com.architect.certviewer.rating.RatingPrompt
import com.architect.certviewer.tools.SelfSignedCertificates
import com.architect.certviewer.ui.chooseValue
import com.intellij.notification.NotificationGroupManager
import com.intellij.notification.NotificationType
import com.intellij.terminal.frontend.toolwindow.TerminalToolWindowTabsManager
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.fileChooser.FileChooser
import com.intellij.openapi.fileChooser.FileChooserDescriptorFactory
import com.intellij.openapi.fileEditor.OpenFileDescriptor
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.project.guessProjectDir
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.openapi.application.PathManager
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermission

class LocalDevCaAction : DumbAwareAction() {
    override fun update(e: AnActionEvent) { e.presentation.isEnabled = e.project != null }
    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        val paths = LocalDevCa.Paths(PathManager.getConfigDir().resolve("certview/local-dev-ca"))
        val exists = Files.exists(paths.certificate)
        val operations = if (exists) EXISTING_OPERATIONS else listOf("Create local development CA...")
        when (choose(project, "CertView Local Development CA", operations) ?: return) {
            "Create local development CA..." -> create(project, paths)
            "Issue certificate..." -> issue(project, paths)
            "Show CA certificate" -> open(project, paths.certificate)
            "Install CA into trust store..." -> trust(project, paths, LocalDevCa.TrustOperation.INSTALL)
            "Uninstall CA from trust store..." -> trust(project, paths, LocalDevCa.TrustOperation.UNINSTALL)
        }
    }

    private fun create(project: Project, paths: LocalDevCa.Paths) {
        val name = Messages.showInputDialog(project, "CA name", TITLE, null, LocalDevCa.defaultName(), null)?.trim()?.takeIf(String::isNotEmpty) ?: return
        withNewPassword(project, "Password used to encrypt the CA private key") { password ->
            runCatching { LocalDevCa.create(paths, password, name) }
                .onSuccess { notify(project, "Created ${it.name}. Its encrypted private key is stored in the IDE configuration directory."); open(project, paths.certificate) }
                .onFailure { error(project, it) }
        }
    }

    private fun issue(project: Project, paths: LocalDevCa.Paths) {
        val info = runCatching { LocalDevCa.info(paths) }.getOrElse { return error(project, it) }
        val caText = Messages.showPasswordDialog(project, "Password for ${info.name}", TITLE, null) ?: return
        val caPassword = caText.toCharArray()
        try {
            val identifiers = Messages.showInputDialog(
                project, "DNS names, wildcards and IP addresses (comma or space separated)", TITLE, null,
                "localhost, 127.0.0.1, ::1", null,
            ) ?: return
            val names = runCatching { SelfSignedCertificates.parseGeneralNames(identifiers) }.getOrElse { return error(project, it) }
            if (names.isEmpty()) return Messages.showErrorDialog(project, "Enter at least one DNS name, wildcard, or IP address.", TITLE)
            val daysText = Messages.showInputDialog(project, "Validity in days (1–${LocalDevCa.MAX_VALIDITY_DAYS})", TITLE, null, LocalDevCa.DEFAULT_VALIDITY_DAYS.toString(), null) ?: return
            val days = daysText.toIntOrNull()?.takeIf { it in 1..LocalDevCa.MAX_VALIDITY_DAYS }
                ?: return Messages.showErrorDialog(project, "Enter a number from 1 to ${LocalDevCa.MAX_VALIDITY_DAYS}.", TITLE)
            val directory = FileChooser.chooseFile(
                FileChooserDescriptorFactory.createSingleFolderDescriptor().withTitle("Choose Certificate Output Directory"),
                project, project.guessProjectDir(),
            ) ?: return
            val proposed = names.first().value.removePrefix("*.").replace(Regex("[^A-Za-z0-9._-]+"), "-")
            val desired = Messages.showInputDialog(project, "Base file name", TITLE, null, proposed, null)?.trim()?.takeIf(FILE_NAME::matches)
                ?: return Messages.showErrorDialog(project, "Use letters, digits, dots, dashes and underscores.", TITLE)
            val confirmed = Messages.showYesNoDialog(
                project,
                "The PEM key export is unencrypted, like mkcert output, and will be written as an owner-readable file where the operating system supports permissions. PKCS#12 and JKS remain password protected. Continue?",
                "Confirm Private Key Export",
                Messages.getWarningIcon(),
            )
            if (confirmed != Messages.YES) return
            withNewPassword(project, "Password for the PKCS#12 and JKS files") { outputPassword ->
                runCatching {
                    val issued = LocalDevCa.issue(paths, caPassword, names, days, outputPassword)
                    val base = freeBase(directory.toNioPath(), desired)
                    val outputs = mapOf(
                        "$base-cert.pem" to issued.certificatePem.toByteArray(),
                        "$base-key.pem" to issued.privateKeyPem.toByteArray(),
                        "$base.p12" to issued.pkcs12,
                        "$base.jks" to issued.jks,
                    )
                    outputs.forEach { (name, bytes) ->
                        val target = directory.toNioPath().resolve(name)
                        Files.write(target, bytes, StandardOpenOption.CREATE_NEW)
                        if (!name.endsWith("-cert.pem")) runCatching {
                            Files.setPosixFilePermissions(target, setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE))
                        }
                    }
                    directory.refresh(false, false)
                    open(project, directory.toNioPath().resolve("$base-cert.pem"))
                    notify(project, "Exported ${outputs.keys.joinToString()}.")
                }.onFailure { error(project, it) }
            }
        } finally {
            caPassword.fill('\u0000')
        }
    }

    private fun trust(project: Project, paths: LocalDevCa.Paths, operation: LocalDevCa.TrustOperation) {
        val selected = choose(project, if (operation == LocalDevCa.TrustOperation.INSTALL) "Install CA" else "Uninstall CA", listOf("Operating system trust store", "IDE/JDK cacerts")) ?: return
        val store = if (selected.startsWith("Operating")) LocalDevCa.TrustStore.OS else LocalDevCa.TrustStore.JDK
        val info = runCatching { LocalDevCa.info(paths) }.getOrElse { return error(project, it) }
        val linuxTool = if (Files.isExecutable(Path.of("/usr/bin/update-ca-trust"))) "update-ca-trust" else "update-ca-certificates"
        val command = LocalDevCa.trustCommand(store, operation, paths.certificate, linuxTool = linuxTool, caName = info.name)
        val verb = if (operation == LocalDevCa.TrustOperation.INSTALL) "install" else "uninstall"
        val confirmed = Messages.showYesNoDialog(
            project,
            "CertView will run this exact command to $verb the CA:\n\n$command\n\nContinue?",
            "Confirm Trust Store Change",
            "Run Command",
            "Cancel",
            Messages.getWarningIcon(),
        )
        if (confirmed != Messages.YES) return
        runCatching {
            val terminal = TerminalToolWindowTabsManager.getInstance(project)
                .createTabBuilder()
                .workingDirectory(project.basePath ?: System.getProperty("user.dir"))
                .tabName("CertView CA ${operation.name.lowercase()}")
                .requestFocus(true)
                .deferSessionStartUntilUiShown(true)
                .createTab()
                .view
            terminal.createSendTextBuilder().shouldExecute().send(command)
        }.onFailure { error(project, it) }
    }

    private fun open(project: Project, path: Path) {
        LocalFileSystem.getInstance().refreshAndFindFileByNioFile(path)?.let { OpenFileDescriptor(project, it).navigate(true) }
    }

    private inline fun withNewPassword(project: Project, prompt: String, block: (CharArray) -> Unit) {
        val first = Messages.showPasswordDialog(project, prompt, TITLE, null) ?: return
        if (first.length < 8) return Messages.showErrorDialog(project, "Use at least 8 characters.", TITLE)
        val second = Messages.showPasswordDialog(project, "Enter the password again", TITLE, null) ?: return
        if (first != second) return Messages.showErrorDialog(project, "Passwords do not match.", TITLE)
        val password = first.toCharArray()
        try { block(password) } finally { password.fill('\u0000') }
    }

    private fun choose(project: Project, title: String, values: List<String>): String? {
        return chooseValue(project, title, values)
    }

    private fun freeBase(directory: Path, desired: String): String = generateSequence(1) { it + 1 }.map { if (it == 1) desired else "$desired-$it" }.first { base ->
        listOf("$base-cert.pem", "$base-key.pem", "$base.p12", "$base.jks").none { Files.exists(directory.resolve(it)) }
    }

    private fun notify(project: Project, message: String) {
        NotificationGroupManager.getInstance().getNotificationGroup(RatingPrompt.NOTIFICATION_GROUP)
            .createNotification(TITLE, message, NotificationType.INFORMATION).notify(project)
    }

    private fun error(project: Project, failure: Throwable) { Messages.showErrorDialog(project, failure.message ?: "Local CA operation failed", TITLE) }

    private companion object {
        const val TITLE = "CertView Local Development CA"
        val FILE_NAME = Regex("^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
        val EXISTING_OPERATIONS = listOf("Issue certificate...", "Show CA certificate", "Install CA into trust store...", "Uninstall CA from trust store...")
    }
}
