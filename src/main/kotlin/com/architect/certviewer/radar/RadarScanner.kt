package com.architect.certviewer.radar

import com.architect.certviewer.ViewerEditorProvider
import com.architect.certviewer.X509ParserService
import com.architect.certviewer.model.CertificateDocument
import com.architect.certviewer.model.CertificateDocuments
import com.architect.certviewer.settings.KeystorePasswords
import com.intellij.openapi.application.ReadAction
import com.intellij.openapi.components.service
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.project.Project
import com.intellij.openapi.project.guessProjectDir
import com.intellij.openapi.vfs.VfsUtilCore
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.psi.search.FilenameIndex
import com.intellij.psi.search.GlobalSearchScope
import java.nio.file.FileSystems
import java.nio.file.Path
import java.security.cert.X509Certificate
import java.time.Instant

data class RadarFinding(val issue: RadarIssue, val file: VirtualFile, val path: String)

data class RadarReport(
    val findings: List<RadarFinding>,
    val scannedFiles: Int,
    val skippedLargeFiles: Int,
    val truncated: Boolean,
    val finishedAt: Instant,
) {
    fun count(kind: RadarKind) = findings.count { it.issue.kind == kind }
}

/** Finds certificate files and keystores in project content (excluded folders and libraries are skipped) and runs [RadarRules]. */
class RadarScanner(private val project: Project, private val expiringDays: Int, exclusions: List<String>) {
    private val matchers = exclusions.map(String::trim).filter(String::isNotEmpty).map { FileSystems.getDefault().getPathMatcher("glob:$it") }

    fun scan(indicator: ProgressIndicator): RadarReport {
        val (candidates, truncated) = findCandidates()
        val findings = mutableListOf<RadarFinding>()
        var skipped = 0
        val now = Instant.now()
        candidates.forEachIndexed { index, file ->
            indicator.checkCanceled()
            indicator.fraction = index.toDouble() / candidates.size
            indicator.text2 = file.name
            if (file.length > MAX_FILE_BYTES) {
                skipped++
                return@forEachIndexed
            }
            val path = relativePath(file)
            findings += scanFile(file, now).map { RadarFinding(it, file, path) }
        }
        return RadarReport(findings.sortedWith(compareBy({ it.issue.kind.severity }, { it.issue.notAfter ?: Instant.MAX }, { it.path })), candidates.size - skipped, skipped, truncated, Instant.now())
    }

    private fun findCandidates(): Pair<List<VirtualFile>, Boolean> = ReadAction.nonBlocking<Pair<List<VirtualFile>, Boolean>> {
        val scope = GlobalSearchScope.projectScope(project)
        val files = ViewerEditorProvider.VIEWER_EXTENSIONS
            .flatMap { FilenameIndex.getAllFilesByExt(project, it, scope) }
            .filter { !it.isDirectory && !isExcluded(it) }
            .distinct()
            .sortedBy { it.path }
        files.take(MAX_FILES) to (files.size > MAX_FILES)
    }.inSmartMode(project).executeSynchronously()

    private fun scanFile(file: VirtualFile, now: Instant): List<RadarIssue> {
        val content = try {
            file.contentsToByteArray()
        } catch (e: Exception) {
            return emptyList()
        }
        val keystoreType = ViewerEditorProvider.KEYSTORE_TYPES[file.extension?.lowercase()]
        if (keystoreType != null) {
            val certificates = openKeystore(file, content, keystoreType)
                ?: return listOf(RadarIssue(RadarKind.LOCKED_KEYSTORE, "", "Password protected: open it and tick Remember password to include it in the Radar"))
            return RadarRules.analyze(certificates, null, now, expiringDays)
        }
        val document = CertificateDocuments.parse(content) as? CertificateDocument.Certificates ?: return emptyList()
        val pemText = if (content.firstOrNull() == 0x30.toByte()) null else String(content, Charsets.UTF_8)
        return RadarRules.analyze(document.certificates, pemText, now, expiringDays)
    }

    private fun openKeystore(file: VirtualFile, content: ByteArray, type: String): List<X509Certificate>? {
        val parser = service<X509ParserService>()
        fun open(password: CharArray?) = runCatching { parser.parseKeystore(content, password, type) }.getOrNull()?.takeIf { it.isNotEmpty() }
        open(null)?.let { return it }
        open(CharArray(0))?.let { return it }
        val stored = KeystorePasswords.get(file) ?: return null
        return try {
            open(stored)
        } finally {
            stored.fill('\u0000')
        }
    }

    private fun relativePath(file: VirtualFile): String =
        project.guessProjectDir()?.let { VfsUtilCore.getRelativePath(file, it) } ?: file.path

    private fun isExcluded(file: VirtualFile): Boolean {
        if (matchers.isEmpty()) return false
        val relative = Path.of(relativePath(file))
        return matchers.any { it.matches(relative) }
    }

    companion object {
        const val MAX_FILE_BYTES = 8L * 1024 * 1024
        const val MAX_FILES = 2_000
    }
}
