package com.architect.certviewer

import com.architect.certviewer.bundle.BundleReview
import com.architect.certviewer.bundle.PemBundleFiles
import com.architect.certviewer.ui.CertificateDetailView
import com.intellij.openapi.command.WriteCommandAction
import com.intellij.psi.PsiManager
import com.intellij.openapi.fileEditor.FileEditor
import com.intellij.openapi.fileEditor.FileEditorPolicy
import com.intellij.openapi.fileEditor.FileEditorProvider
import com.intellij.openapi.project.DumbAware
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.openapi.util.UserDataHolderBase
import java.security.cert.X509Certificate
import javax.swing.JComponent
import com.intellij.openapi.util.Key
import com.intellij.openapi.fileEditor.FileEditorState
import java.beans.PropertyChangeListener

import com.intellij.openapi.components.service
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.ReadAction
import com.intellij.openapi.fileEditor.FileDocumentManager

class ViewerEditorProvider : FileEditorProvider, DumbAware {
    override fun accept(project: Project, file: VirtualFile): Boolean {
        val ext = file.extension?.lowercase() ?: ""
        return ext in listOf("pem", "crt", "cer", "der", "p12", "pfx", "jks", "jceks")
    }

    override fun createEditor(project: Project, file: VirtualFile): FileEditor {
        return CertificateFileEditor(project, file)
    }

    override fun getEditorTypeId(): String = "x509-certificate-viewer"

    // Text formats keep the default text editor as a second tab; binary formats have none.
    override fun getPolicy(): FileEditorPolicy = FileEditorPolicy.PLACE_BEFORE_DEFAULT_EDITOR
}

class CertificateFileEditor(private val project: Project, private val file: VirtualFile) : UserDataHolderBase(), FileEditor {
    private val view = CertificateDetailView()

    @Volatile
    private var disposed = false

    @Volatile
    private var loadedStamp = -1L

    init {
        // createEditor() runs on the EDT. Reading the file and parsing it are
        // slow operations (keystores are allowed up to 10 MiB and the password
        // prompt is modal), so do that on a pooled thread and let the view fill
        // in when the result is ready.
        view.displayLoading()
        ApplicationManager.getApplication().executeOnPooledThread { loadCertificate() }
    }

    override fun selectNotify() {
        val document = FileDocumentManager.getInstance().getCachedDocument(file) ?: return
        if (document.modificationStamp != loadedStamp) {
            view.displayLoading()
            ApplicationManager.getApplication().executeOnPooledThread { loadCertificate() }
        }
    }

    // Unsaved edits from the Text tab live only in the document. Otherwise read the raw
    // bytes: a DER .crt/.cer would not survive a round trip through document text.
    private fun readContent(): ByteArray = ReadAction.computeBlocking<ByteArray, Exception> {
        val documentManager = FileDocumentManager.getInstance()
        val document = documentManager.getCachedDocument(file)
        loadedStamp = document?.modificationStamp ?: -1L
        if (document != null && documentManager.isDocumentUnsaved(document)) {
            document.text.toByteArray(Charsets.UTF_8)
        } else {
            file.contentsToByteArray()
        }
    }

    private fun loadCertificate() {
        if (disposed) return
        val parser = service<X509ParserService>()
        val extension = file.extension?.lowercase() ?: ""

        try {
            val keystoreType = when (extension) {
                "p12", "pfx" -> "PKCS12"
                "jks" -> "JKS"
                "jceks" -> "JCEKS"
                else -> null
            }

            val maxBytes = if (keystoreType != null) {
                X509ParserService.MAX_KEYSTORE_BYTES
            } else {
                X509ParserService.MAX_CERTIFICATE_BYTES
            }
            if (file.length > maxBytes) {
                view.displayError(
                    "File is too large for Certificate Viewer. Maximum supported size is ${X509ParserService.formatBytes(maxBytes.toLong())}.",
                )
                return
            }

            val content = readContent()

            if (keystoreType != null) {
                var certs: List<X509Certificate> = emptyList()
                val tryParse = { pwd: CharArray? ->
                    try {
                        parser.parseKeystore(content, pwd, keystoreType)
                    } catch (e: Exception) {
                        null
                    }
                }

                // Initial try (some stores allow empty/null)
                val initialCerts = tryParse(null) ?: tryParse("".toCharArray())
                
                if (initialCerts != null && initialCerts.isNotEmpty()) {
                    certs = initialCerts
                } else if (!disposed) {
                    // Password likely required
                    val app = ApplicationManager.getApplication()
                    val showDialogAndParse = {
                        val dialog = com.architect.certviewer.ui.PasswordDialog(keystoreType)
                        if (dialog.showAndGet()) {
                            val password = dialog.getPassword()
                            val ksCerts = try {
                                tryParse(password)
                            } finally {
                                // Keep the keystore password out of the heap
                                // once it has served its purpose.
                                password.fill('\u0000')
                            }
                            if (ksCerts != null && ksCerts.isNotEmpty()) {
                                certs = ksCerts
                            } else {
                                view.displayError("Wrong password or invalid Keystore ($keystoreType) file")
                            }
                        } else {
                            view.displayError("Input cancelled by user")
                        }
                    }

                    if (app.isDispatchThread) {
                        showDialogAndParse()
                    } else {
                        app.invokeAndWait(showDialogAndParse)
                    }
                }
                
                if (certs.isNotEmpty()) {
                    view.displayCertificates(certs)
                }
            } else {
                val derCert = parser.parseDer(content)
                if (derCert != null) {
                    view.displayCertificate(derCert)
                } else {
                    val text = String(content, Charsets.UTF_8)
                    val certs = parser.parseCertificates(text)
                    if (certs.isNotEmpty()) {
                        val review = reviewBundle(text)
                        view.displayCertificates(certs, review?.findings.orEmpty(), review?.reorderedText?.let { ::reorderChain })
                    } else {
                        view.displayError("Unsupported file format or invalid certificate")
                    }
                }
            }
        } catch (e: Exception) {
            if (!disposed) {
                view.displayError("Error loading certificate: ${e.message}")
            }
        }
    }

    private fun reviewBundle(text: String) = ReadAction.computeBlocking<BundleReview?, Exception> {
        val psiFile = PsiManager.getInstance(project).findFile(file)
        if (psiFile == null || !PemBundleFiles.isEnabled(project, psiFile)) null else PemBundleFiles.review(file, text)
    }

    private fun reorderChain() {
        val document = FileDocumentManager.getInstance().getDocument(file) ?: return
        WriteCommandAction.runWriteCommandAction(project, "Reorder Certificate Chain", null, { PemBundleFiles.reorder(document) })
        view.displayLoading()
        ApplicationManager.getApplication().executeOnPooledThread { loadCertificate() }
    }

    override fun getComponent(): JComponent = view.content
    override fun getPreferredFocusedComponent(): JComponent? = view.content
    override fun getFile(): VirtualFile = file
    override fun getName(): String = "Certificate Viewer"
    override fun setState(state: FileEditorState) {}
    override fun isModified(): Boolean = false
    override fun isValid(): Boolean = true
    override fun addPropertyChangeListener(listener: PropertyChangeListener) {}
    override fun removePropertyChangeListener(listener: PropertyChangeListener) {}
    override fun dispose() {
        disposed = true
    }
}
