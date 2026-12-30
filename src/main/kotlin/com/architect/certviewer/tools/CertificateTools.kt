package com.architect.certviewer.tools

import com.architect.certviewer.ViewerEditorProvider
import com.architect.certviewer.X509ParserService
import com.architect.certviewer.model.CertificateDocument
import com.architect.certviewer.model.CertificateDocuments
import com.architect.certviewer.model.CertificateFields
import com.architect.certviewer.settings.KeystoreOpener
import com.architect.certviewer.settings.KeystoreResult
import com.intellij.openapi.progress.ProgressManager
import com.intellij.openapi.project.Project
import com.intellij.openapi.vfs.VirtualFile
import java.security.cert.X509Certificate
import java.util.Base64

/** Pure helpers behind the Tools > CertView actions. */
object CertificateTools {
    fun toPem(certificates: List<X509Certificate>): String = certificates.distinctBy { it.encoded.toList() }.joinToString("") { cert ->
        "-----BEGIN CERTIFICATE-----\n" + Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(cert.encoded) + "\n-----END CERTIFICATE-----\n"
    }

    /** `name.pem`, or `name-2.pem`, `name-3.pem`… when taken. */
    fun freeName(baseName: String, extension: String, exists: (String) -> Boolean): String =
        generateSequence(1) { it + 1 }.map { if (it == 1) "$baseName.$extension" else "$baseName-$it.$extension" }.first { !exists(it) }

    data class ComparisonRow(val field: String, val first: String, val second: String) {
        val differs: Boolean get() = first != second
    }

    fun compare(first: X509Certificate, second: X509Certificate): List<ComparisonRow> {
        val a = CertificateFields.of(first).toMap()
        val b = CertificateFields.of(second).toMap()
        return (a.keys + b.keys).map { field -> ComparisonRow(field, a[field] ?: "—", b[field] ?: "—") }
    }

    fun dnsNames(text: String): List<String> = text.split(',', ' ', '\n', ';').map(String::trim).filter(String::isNotEmpty).distinct()
}

sealed interface LoadResult {
    class Loaded(val certificates: List<X509Certificate>) : LoadResult
    class Failed(val message: String) : LoadResult
}

/** Reads the certificates of a file for a tool, asking for a keystore password when needed, under a modal progress. */
object CertificateSources {
    fun isKeystore(file: VirtualFile): Boolean = file.extension?.lowercase() in ViewerEditorProvider.KEYSTORE_TYPES

    fun load(project: Project, file: VirtualFile): LoadResult =
        ProgressManager.getInstance().runProcessWithProgressSynchronously<LoadResult, Exception>({ read(file) }, "Reading ${file.name}", true, project)

    private fun read(file: VirtualFile): LoadResult {
        val type = ViewerEditorProvider.KEYSTORE_TYPES[file.extension?.lowercase()]
        val limit = if (type != null) X509ParserService.MAX_KEYSTORE_BYTES else X509ParserService.MAX_CERTIFICATE_BYTES
        if (file.length > limit) return LoadResult.Failed("${file.name} is larger than ${X509ParserService.formatBytes(limit.toLong())}.")
        val content = file.contentsToByteArray()
        if (type != null) {
            return when (val result = KeystoreOpener.open(file, content, type)) {
                is KeystoreResult.Opened ->
                    if (result.certificates.isEmpty()) LoadResult.Failed("${file.name} opened, but Java finds no certificates in it.")
                    else LoadResult.Loaded(result.certificates)
                KeystoreResult.Cancelled -> LoadResult.Failed("Cancelled.")
                KeystoreResult.WrongPassword -> LoadResult.Failed("Wrong password or invalid $type keystore.")
                is KeystoreResult.UnsupportedMac -> LoadResult.Failed("Unsupported $type MAC, the password could not be checked: ${result.reason}.")
            }
        }
        val document = CertificateDocuments.parse(content) as? CertificateDocument.Certificates
            ?: return LoadResult.Failed("${file.name} holds no certificate.")
        return LoadResult.Loaded(document.certificates)
    }
}
