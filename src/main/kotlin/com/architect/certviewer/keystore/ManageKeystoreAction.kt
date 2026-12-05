package com.architect.certviewer.keystore

import com.architect.certviewer.ViewerEditorProvider
import com.architect.certviewer.tools.CertificateTools
import com.architect.certviewer.tools.CompareCertificatesDialog
import com.architect.certviewer.tools.KeyChoice
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.fileChooser.FileChooser
import com.intellij.openapi.fileChooser.FileChooserDescriptorFactory
import com.intellij.openapi.fileEditor.FileEditorManager
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.project.guessProjectDir
import com.intellij.openapi.ui.Messages
import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.openapi.vfs.VirtualFile
import java.nio.file.Files
import java.nio.file.Path
import javax.security.auth.x500.X500Principal

/** A compact, offline UI over [KeystoreManager]. Every destructive write is confirmed and backed up. */
class ManageKeystoreAction : DumbAwareAction() {
    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun actionPerformed(event: AnActionEvent) {
        val project = event.project ?: return
        val selected = event.getData(CommonDataKeys.VIRTUAL_FILE)?.takeIf(::isWritableStore)
        if (selected == null) createStore(project, event.getData(CommonDataKeys.VIRTUAL_FILE)) else manage(project, selected)
    }

    private fun createStore(project: Project, selected: VirtualFile?) {
        val type = choose(project, "Create Keystore", listOf("JKS", "PKCS12")) ?: return
        val directory = chooseDirectory(project, selected) ?: return
        val suggested = if (type == "JKS") "keystore.jks" else "keystore.p12"
        val name = Messages.showInputDialog(project, "File name", "Create $type Keystore", null, suggested, null)?.trim().orEmpty()
        if (name.isEmpty()) return
        withPassword(project, "New keystore password") { password ->
            write(project, directory.toNioPath().resolve(name), KeystoreManager.create(type).bytes(password), "create keystore")
        }
    }

    private fun manage(project: Project, file: VirtualFile) {
        val operation = choose(project, file.name, OPERATIONS) ?: return
        withPassword(project, "Keystore password") { storePassword ->
            val manager = runCatching { KeystoreManager.open(file.contentsToByteArray(), storePassword, storeType(file)) }
                .getOrElse { return@withPassword error(project, "Could not open keystore. Check its password and format.") }
            when (operation) {
                "Import certificate" -> importCertificate(project, file, manager, storePassword)
                "Import private key and chain" -> importPrivateKey(project, file, manager, storePassword)
                "Import PKCS#12 entries" -> importPkcs12(project, file, manager, storePassword)
                "Export entry" -> exportEntry(project, file, manager)
                "Rename alias" -> rename(project, file, manager, storePassword)
                "Delete entry" -> delete(project, file, manager, storePassword)
                "Change entry password" -> changeEntryPassword(project, file, manager, storePassword)
                "Change keystore password" -> changeStorePassword(project, file, manager)
                "Convert keystore" -> convert(project, file, manager)
                "Generate key pair and self-signed certificate" -> generate(project, file, manager, storePassword, false)
                "Generate key pair and CSR" -> generate(project, file, manager, storePassword, true)
                "Compare entries" -> compare(project, file, manager)
            }
        }
    }

    private fun importCertificate(project: Project, file: VirtualFile, manager: KeystoreManager, password: CharArray) {
        val source = chooseFile(project, "Choose PEM or DER Certificate") ?: return
        val alias = input(project, "Alias", source.nameWithoutExtension) ?: return
        mutate(project, file, manager, password) { manager.importCertificate(alias, source.contentsToByteArray()) }
    }

    private fun importPrivateKey(project: Project, file: VirtualFile, manager: KeystoreManager, password: CharArray) {
        val key = chooseFile(project, "Choose Unencrypted PEM Private Key") ?: return
        val chain = chooseFile(project, "Choose PEM or DER Certificate Chain") ?: return
        val alias = input(project, "Alias", key.nameWithoutExtension) ?: return
        withPassword(project, "Entry password") { entryPassword ->
            mutate(project, file, manager, password) {
                manager.importPrivateKey(alias, String(key.contentsToByteArray(), Charsets.UTF_8), chain.contentsToByteArray(), entryPassword)
            }
        }
    }

    private fun importPkcs12(project: Project, file: VirtualFile, manager: KeystoreManager, password: CharArray) {
        val source = chooseFile(project, "Choose PKCS#12 File") ?: return
        withPassword(project, "Source PKCS#12 password") { sourcePassword ->
            mutate(project, file, manager, password) { manager.importPkcs12(source.contentsToByteArray(), sourcePassword, password) }
        }
    }

    private fun exportEntry(project: Project, file: VirtualFile, manager: KeystoreManager) {
        val entry = chooseEntry(project, manager) ?: return
        val format = choose(project, "Export ${entry.alias}", listOf("PEM certificate", "PEM chain", "PKCS12", "PEM private key (unencrypted)")) ?: return
        val directory = file.parent.toNioPath()
        when (format) {
            "PEM certificate" -> write(project, directory.resolve("${entry.alias}.pem"), manager.exportCertificate(entry.alias).toByteArray(), "export certificate")
            "PEM chain" -> write(project, directory.resolve("${entry.alias}-chain.pem"), manager.exportChain(entry.alias).toByteArray(), "export chain")
            "PKCS12" -> withPassword(project, "Entry password") { entryPassword ->
                withPassword(project, "New PKCS#12 password") { outputPassword ->
                    write(project, directory.resolve("${entry.alias}.p12"), manager.exportPkcs12(entry.alias, entryPassword, outputPassword), "export PKCS#12")
                }
            }
            else -> {
                if (Messages.showYesNoDialog(project, "This writes an unencrypted private key. Continue?", "Export Private Key", null) != Messages.YES) return
                withPassword(project, "Entry password") { entryPassword ->
                    write(project, directory.resolve("${entry.alias}.key"), manager.exportPrivateKey(entry.alias, entryPassword).toByteArray(), "export private key")
                }
            }
        }
    }

    private fun rename(project: Project, file: VirtualFile, manager: KeystoreManager, storePassword: CharArray) {
        val entry = chooseEntry(project, manager) ?: return
        val newAlias = input(project, "New alias", entry.alias) ?: return
        if (entry.kind == KeystoreManager.Kind.PRIVATE_KEY) withPassword(project, "Entry password") { entryPassword ->
            mutate(project, file, manager, storePassword) { manager.renameAlias(entry.alias, newAlias, entryPassword) }
        } else mutate(project, file, manager, storePassword) { manager.renameAlias(entry.alias, newAlias) }
    }

    private fun delete(project: Project, file: VirtualFile, manager: KeystoreManager, password: CharArray) {
        val entry = chooseEntry(project, manager) ?: return
        if (Messages.showYesNoDialog(project, "Delete alias '${entry.alias}'? A backup will be created.", "Delete Keystore Entry", null) != Messages.YES) return
        mutate(project, file, manager, password) { manager.delete(entry.alias) }
    }

    private fun changeEntryPassword(project: Project, file: VirtualFile, manager: KeystoreManager, storePassword: CharArray) {
        val entry = chooseEntry(project, manager, privateOnly = true) ?: return
        withPassword(project, "Current entry password") { old -> withPassword(project, "New entry password") { new ->
            mutate(project, file, manager, storePassword) { manager.changeEntryPassword(entry.alias, old, new) }
        } }
    }

    private fun changeStorePassword(project: Project, file: VirtualFile, manager: KeystoreManager) {
        withPassword(project, "New keystore password") { new -> write(project, file.toNioPath(), manager.bytes(new), "change keystore password", forceConfirmation = true) }
    }

    private fun convert(project: Project, file: VirtualFile, manager: KeystoreManager) {
        val targetType = choose(project, "Convert Keystore", listOf("JKS", "PKCS12", "PEM bundle").filter { it != manager.type }) ?: return
        val entryPasswords = mutableMapOf<String, CharArray>()
        try {
            manager.entries().filter { it.kind == KeystoreManager.Kind.PRIVATE_KEY }.forEach { entry ->
                val value = Messages.showPasswordDialog(project, "Password for ${entry.alias}", "Convert to $targetType", null) ?: return
                entryPasswords[entry.alias] = value.toCharArray()
            }
            if (targetType == "PEM bundle") {
                val includeKeys = Messages.showYesNoDialog(
                    project,
                    "Include unencrypted private keys? Choose No for certificates only.",
                    "Export PEM Bundle",
                    null,
                ) == Messages.YES
                if (includeKeys && Messages.showYesNoDialog(project, "Private keys in the PEM bundle will be unencrypted. Continue?", "Export Private Keys", null) != Messages.YES) return
                val pem = manager.pemBundle(entryPasswords, includeKeys)
                write(project, file.parent.toNioPath().resolve("${file.nameWithoutExtension}.pem"), pem.toByteArray(), "export PEM bundle")
                return
            }
            withPassword(project, "New $targetType password") { targetPassword ->
                val converted = manager.convert(targetType, entryPasswords, targetPassword)
                val extension = if (targetType == "JKS") "jks" else "p12"
                write(project, file.parent.toNioPath().resolve("${file.nameWithoutExtension}.$extension"), converted.bytes(targetPassword), "convert keystore")
            }
        } finally {
            entryPasswords.values.forEach { it.fill('\u0000') }
        }
    }

    private fun generate(project: Project, file: VirtualFile, manager: KeystoreManager, storePassword: CharArray, csr: Boolean) {
        val alias = input(project, "Alias", if (csr) "request" else "server") ?: return
        val commonName = input(project, "Common name", "localhost") ?: return
        val dns = input(project, "DNS names (comma separated)", commonName)?.split(',')?.map(String::trim)?.filter(String::isNotEmpty) ?: return
        val choiceLabel = choose(project, "Key algorithm", KeyChoice.entries.map { it.label }) ?: return
        val choice = KeyChoice.entries.first { it.label == choiceLabel }
        withPassword(project, "Entry password") { entryPassword ->
            if (csr) {
                val request = manager.generateCsr(alias, entryPassword, choice, X500Principal("CN=$commonName"), dns)
                mutate(project, file, manager, storePassword) {}
                write(project, file.parent.toNioPath().resolve("$alias.csr"), request.toByteArray(), "write CSR")
            } else mutate(project, file, manager, storePassword) {
                manager.generateSelfSigned(alias, entryPassword, choice, commonName, dns, 365)
            }
        }
    }

    private fun compare(project: Project, file: VirtualFile, manager: KeystoreManager) {
        val first = chooseEntry(project, manager, certificatesOnly = true) ?: return
        val second = chooseEntry(project, manager, certificatesOnly = true) ?: return
        CompareCertificatesDialog(project, first.alias, second.alias, CertificateTools.compare(manager.certificate(first.alias), manager.certificate(second.alias))).show()
    }

    private fun mutate(project: Project, file: VirtualFile, manager: KeystoreManager, password: CharArray, change: () -> Unit) {
        runCatching { change(); write(project, file.toNioPath(), manager.bytes(password), "update keystore", forceConfirmation = true) }
            .onFailure { error(project, it.message ?: "Keystore update failed") }
    }

    private fun write(project: Project, target: Path, bytes: ByteArray, operation: String, forceConfirmation: Boolean = false) {
        val exists = Files.exists(target)
        if ((exists || forceConfirmation) && Messages.showYesNoDialog(project, "Replace $target? CertView will create a sibling .bak backup.", "Confirm $operation", null) != Messages.YES) return
        runCatching { KeystoreManager.writeSafely(target, bytes, overwriteConfirmed = exists || forceConfirmation) }
            .onSuccess { LocalFileSystem.getInstance().refreshAndFindFileByNioFile(target)?.let { FileEditorManager.getInstance(project).openFile(it, true) } }
            .onFailure { error(project, it.message ?: "$operation failed") }
    }

    private fun chooseEntry(project: Project, manager: KeystoreManager, privateOnly: Boolean = false, certificatesOnly: Boolean = false): KeystoreManager.Entry? {
        val entries = manager.entries().filter { (!privateOnly || it.kind == KeystoreManager.Kind.PRIVATE_KEY) && (!certificatesOnly || it.certificates > 0) }
        val alias = choose(project, "Choose Entry", entries.map { "${it.alias} — ${it.kind.name.lowercase().replace('_', ' ')}" }) ?: return null
        return entries.first { alias.startsWith("${it.alias} —") }
    }

    private fun choose(project: Project, title: String, values: List<String>): String? {
        if (values.isEmpty()) return null
        val index = Messages.showChooseDialog(project, "Choose an operation", title, null, values.toTypedArray(), values.first())
        return values.getOrNull(index)
    }

    private fun input(project: Project, label: String, initial: String): String? =
        Messages.showInputDialog(project, label, "CertView Keystore", null, initial, null)?.trim()?.takeIf(String::isNotEmpty)

    private inline fun withPassword(project: Project, label: String, block: (CharArray) -> Unit) {
        val text = Messages.showPasswordDialog(project, label, "CertView Keystore", null) ?: return
        val chars = text.toCharArray()
        try { block(chars) } finally { chars.fill('\u0000') }
    }

    private fun chooseFile(project: Project, title: String): VirtualFile? =
        FileChooser.chooseFile(FileChooserDescriptorFactory.createSingleFileNoJarsDescriptor().withTitle(title), project, project.guessProjectDir())

    private fun chooseDirectory(project: Project, selected: VirtualFile?): VirtualFile? =
        FileChooser.chooseFile(FileChooserDescriptorFactory.createSingleFolderDescriptor().withTitle("Choose Keystore Directory"), project, selected?.let { if (it.isDirectory) it else it.parent } ?: project.guessProjectDir())

    private fun error(project: Project, message: String) { Messages.showErrorDialog(project, message, "CertView Keystore") }
    private fun storeType(file: VirtualFile): String = ViewerEditorProvider.KEYSTORE_TYPES[file.extension?.lowercase()] ?: error("Unsupported keystore")
    private fun isWritableStore(file: VirtualFile): Boolean = !file.isDirectory && file.extension?.lowercase() in setOf("jks", "p12", "pfx")

    private companion object {
        val OPERATIONS = listOf(
            "Import certificate", "Import private key and chain", "Import PKCS#12 entries", "Export entry", "Rename alias",
            "Delete entry", "Change entry password", "Change keystore password", "Convert keystore",
            "Generate key pair and self-signed certificate", "Generate key pair and CSR", "Compare entries",
        )
    }
}
