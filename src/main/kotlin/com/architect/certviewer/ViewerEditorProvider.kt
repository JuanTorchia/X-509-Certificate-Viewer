package com.architect.certviewer

import com.architect.certviewer.bundle.BundleReview
import com.architect.certviewer.bundle.PemBundleFiles
import com.architect.certviewer.model.CertificateDocument
import com.architect.certviewer.model.CertificateDocuments
import com.architect.certviewer.rating.RatingPrompt
import com.architect.certviewer.remote.FetchedChainReport
import com.architect.certviewer.remote.FetchedChains
import com.architect.certviewer.settings.KeystoreOpener
import com.architect.certviewer.settings.KeystorePasswords
import com.architect.certviewer.settings.KeystoreResult
import com.architect.certviewer.ui.CertificateDetailView
import com.architect.certviewer.revocation.RevocationChecker
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.application.ReadAction
import com.intellij.openapi.command.WriteCommandAction
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.fileEditor.FileEditor
import com.intellij.openapi.fileEditor.FileEditorPolicy
import com.intellij.openapi.fileEditor.FileEditorProvider
import com.intellij.openapi.fileEditor.FileEditorState
import com.intellij.openapi.fileTypes.PlainTextFileType
import com.intellij.openapi.fileTypes.UnknownFileType
import com.intellij.openapi.project.DumbAware
import com.intellij.openapi.project.Project
import com.intellij.openapi.util.UserDataHolderBase
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.psi.PsiManager
import java.beans.PropertyChangeListener
import java.security.cert.X509Certificate
import javax.swing.JComponent

class ViewerEditorProvider : FileEditorProvider, DumbAware {
    override fun accept(project: Project, file: VirtualFile): Boolean {
        if (file.isDirectory) return false
        val extension = file.extension?.lowercase() ?: ""
        if (extension in PemFileType.EXTENSIONS) return isDerOrRecognisedPem(file)
        if (extension in VIEWER_EXTENSIONS) return true
        val sniffed = extension in SNIFFED_EXTENSIONS ||
            (extension.isEmpty() && (file.fileType is PlainTextFileType || file.fileType is UnknownFileType))
        return sniffed && file.length <= X509ParserService.MAX_CERTIFICATE_BYTES && hasCertificateContent(file)
    }

    override fun createEditor(project: Project, file: VirtualFile): FileEditor {
        return CertificateFileEditor(project, file)
    }

    override fun getEditorTypeId(): String = EDITOR_TYPE_ID

    // Text formats keep the default text editor as a second tab; binary formats have none.
    override fun getPolicy(): FileEditorPolicy = FileEditorPolicy.PLACE_BEFORE_DEFAULT_EDITOR

    companion object {
        const val EDITOR_TYPE_ID = "x509-certificate-viewer"

        val KEYSTORE_TYPES = mapOf("p12" to "PKCS12", "pfx" to "PKCS12", "jks" to "JKS", "jceks" to "JCEKS")
        val VIEWER_EXTENSIONS = PemFileType.EXTENSIONS + setOf("der", "p7b", "p7c", "crl") + KEYSTORE_TYPES.keys

        /** Files that open in the viewer only when their bytes hold a certificate, request or CRL; also plain files without extension. */
        private val SNIFFED_EXTENSIONS = setOf("txt", "key")
        private const val SNIFF_BYTES = 64 * 1024

        /**
         * A .pem often holds only a private key or DH parameters, which belong in the text editor. Any DER or
         * oversized file is still accepted: the viewer explains what is wrong with it better than a text editor.
         */
        private fun isDerOrRecognisedPem(file: VirtualFile): Boolean = try {
            if (file.length > X509ParserService.MAX_CERTIFICATE_BYTES) {
                true
            } else {
                // VirtualFile.getInputStream() drops the BOM that tells UTF-16 from UTF-8.
                val content = file.contentsToByteArray()
                content.firstOrNull() == 0x30.toByte() || CertificateDocuments.hasRecognisedPemBlock(CertificateDocuments.decodePemText(content))
            }
        } catch (e: Exception) {
            false
        }

        private fun hasCertificateContent(file: VirtualFile): Boolean = try {
            val head = file.contentsToByteArray().let { it.copyOf(minOf(it.size, SNIFF_BYTES)) }
            if (head.firstOrNull() == 0x30.toByte()) {
                file.length <= SNIFF_BYTES && CertificateDocuments.parse(head) != null
            } else {
                CertificateDocuments.hasRecognisedPemBlock(CertificateDocuments.decodePemText(head))
            }
        } catch (e: Exception) {
            false
        }
    }
}

class CertificateFileEditor(private val project: Project, private val file: VirtualFile) : UserDataHolderBase(), FileEditor {
    private val view = CertificateDetailView()

    @Volatile
    private var disposed = false

    // What the view shows: unsaved document text (its stamp) or the file on disk (NO_DOCUMENT and the file's stamp).
    @Volatile
    private var loadedDocumentStamp = NO_DOCUMENT

    @Volatile
    private var loadedFileStamp = -1L

    init {
        // createEditor() runs on the EDT. Reading the file and parsing it are
        // slow operations (keystores are allowed up to 10 MiB and the password
        // prompt is modal), so do that on a pooled thread and let the view fill
        // in when the result is ready.
        reload()
    }

    // Reload only when the content changed. Creating the Text tab's document is not a change, and a reload
    // then would rebuild the view under the user's pointer.
    override fun selectNotify() {
        val documentManager = FileDocumentManager.getInstance()
        val document = documentManager.getCachedDocument(file)
        val stale = if (document != null && documentManager.isDocumentUnsaved(document)) {
            document.modificationStamp != loadedDocumentStamp
        } else {
            loadedDocumentStamp != NO_DOCUMENT || file.modificationStamp != loadedFileStamp
        }
        if (stale) reload()
    }

    private fun reload() {
        view.displayLoading()
        ApplicationManager.getApplication().executeOnPooledThread { loadCertificate() }
    }

    // Unsaved edits from the Text tab live only in the document. Otherwise read the raw
    // bytes: a DER .crt/.cer would not survive a round trip through document text.
    private fun readContent(): ByteArray = ReadAction.computeBlocking<ByteArray, Exception> {
        val documentManager = FileDocumentManager.getInstance()
        val document = documentManager.getCachedDocument(file)
        if (document != null && documentManager.isDocumentUnsaved(document)) {
            loadedDocumentStamp = document.modificationStamp
            document.text.toByteArray(Charsets.UTF_8)
        } else {
            loadedDocumentStamp = NO_DOCUMENT
            loadedFileStamp = file.modificationStamp
            file.contentsToByteArray()
        }
    }

    private fun loadCertificate() {
        if (disposed) return
        val keystoreType = ViewerEditorProvider.KEYSTORE_TYPES[file.extension?.lowercase()]

        try {
            val maxBytes = if (keystoreType != null) X509ParserService.MAX_KEYSTORE_BYTES else X509ParserService.maxDocumentBytes(file.extension)
            if (file.length > maxBytes) {
                view.displayError(
                    "File is too large for Certificate Viewer. Maximum supported size is ${X509ParserService.formatBytes(maxBytes.toLong())}.",
                )
                return
            }

            val content = readContent()
            if (keystoreType != null) loadKeystore(content, keystoreType) else loadDocument(content, maxBytes)
        } catch (e: Exception) {
            if (!disposed) {
                view.displayError("Error loading certificate: ${e.message}")
            }
        }
    }

    private fun loadDocument(content: ByteArray, maxBytes: Int) {
        when (val document = CertificateDocuments.parse(content, maxBytes)) {
            is CertificateDocument.Certificates -> {
                // Bundle review works on PEM text; DER content has no blocks to review.
                val review = if (content.firstOrNull() == 0x30.toByte()) null else reviewBundle(CertificateDocuments.decodePemText(content))
                // A fetched chain lives in a read-only in-memory file: it can be saved, not reordered in place.
                val fetched = file.getUserData(FetchedChainReport.KEY)
                lateinit var show: (List<com.architect.certviewer.revocation.RevocationResult>?) -> Unit
                show = { revocation ->
                    view.displayCertificates(
                        document.certificates,
                        review?.findings.orEmpty(),
                        review?.reorderedText?.takeIf { file.isWritable }?.let { ::reorderChain },
                        connection = fetched,
                        onSavePem = fetched?.let { { FetchedChains.saveAsPem(project, file) } },
                        revocation = revocation,
                        onCheckRevocation = {
                            ApplicationManager.getApplication().executeOnPooledThread {
                                val results = RevocationChecker.checkChain(document.certificates)
                                ApplicationManager.getApplication().invokeLater { if (!disposed) show(results) }
                            }
                        },
                    )
                }
                show(null)
            }
            is CertificateDocument.Requests -> view.displayRequests(document.requests)
            is CertificateDocument.RevocationLists -> view.displayRevocationLists(document.crls)
            null -> {
                view.displayError("Unsupported file format or invalid certificate")
                return
            }
        }
        onSuccessfulView()
    }

    private fun loadKeystore(content: ByteArray, keystoreType: String) {
        when (val result = KeystoreOpener.open(file, content, keystoreType, prompt = !disposed)) {
            is KeystoreResult.Opened -> showKeystore(result.certificates, result.remembered, result.algorithms)
            KeystoreResult.Cancelled -> view.displayError("Input cancelled by user")
            KeystoreResult.WrongPassword -> view.displayError("Wrong password or invalid Keystore ($keystoreType) file")
            is KeystoreResult.UnsupportedMac -> view.displayError("Unsupported $keystoreType MAC, the password could not be checked: ${result.reason}")
        }
    }

    private fun showKeystore(certs: List<X509Certificate>, remembered: Boolean, algorithms: com.architect.certviewer.settings.Pkcs12Algorithms?) {
        lateinit var show: (List<com.architect.certviewer.revocation.RevocationResult>?) -> Unit
        show = { revocation ->
            view.displayCertificates(
                certs,
                onForgetPassword = if (remembered) ::forgetPassword else null,
                keystoreAlgorithms = algorithms,
                emptyKeystore = certs.isEmpty(),
                revocation = revocation,
                onCheckRevocation = if (certs.isEmpty()) null else {
                    {
                        ApplicationManager.getApplication().executeOnPooledThread {
                            val results = RevocationChecker.checkChain(certs)
                            ApplicationManager.getApplication().invokeLater { if (!disposed) show(results) }
                        }
                    }
                },
            )
        }
        show(null)
        onSuccessfulView()
    }

    private fun forgetPassword() {
        ApplicationManager.getApplication().executeOnPooledThread {
            KeystorePasswords.forget(file)
            loadCertificate()
        }
    }

    private fun onSuccessfulView() {
        if (!disposed) RatingPrompt.getInstance().onSuccessfulView(project)
    }

    private fun reviewBundle(text: String) = ReadAction.computeBlocking<BundleReview?, Exception> {
        val psiFile = PsiManager.getInstance(project).findFile(file)
        if (psiFile == null || !PemBundleFiles.isEnabled(project, psiFile)) null else PemBundleFiles.review(file, text)
    }

    private fun reorderChain() {
        val document = FileDocumentManager.getInstance().getDocument(file) ?: return
        WriteCommandAction.runWriteCommandAction(project, "Reorder Certificate Chain", null, { PemBundleFiles.reorder(document) })
        reload()
    }

    override fun getComponent(): JComponent = view.content
    override fun getPreferredFocusedComponent(): JComponent = view.focusTarget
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

    private companion object {
        const val NO_DOCUMENT = -1L
    }
}
