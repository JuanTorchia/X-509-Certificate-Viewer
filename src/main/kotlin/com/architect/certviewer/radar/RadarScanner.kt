package com.architect.certviewer.radar

import com.architect.certviewer.ViewerEditorProvider
import com.architect.certviewer.model.CertificateDocument
import com.architect.certviewer.model.CertificateDocuments
import com.architect.certviewer.model.PublicTlsLifetimes
import com.architect.certviewer.model.Validity
import com.architect.certviewer.revocation.RevocationChecker
import com.architect.certviewer.revocation.RevocationMethod
import com.architect.certviewer.revocation.RevocationStatus
import com.architect.certviewer.settings.KeystoreFiles
import com.architect.certviewer.settings.KeystoreOpener
import com.architect.certviewer.settings.KeystoreResult
import com.intellij.openapi.application.ReadAction
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.project.Project
import com.intellij.openapi.project.guessProjectDir
import com.intellij.openapi.vfs.VfsUtilCore
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.psi.search.FilenameIndex
import com.intellij.psi.search.GlobalSearchScope
import java.nio.file.FileSystems
import java.nio.file.Path
import java.time.Instant

data class RadarFinding(val issue: RadarIssue, val file: VirtualFile, val path: String)

data class RadarReport(
    val findings: List<RadarFinding>,
    val scannedFiles: Int,
    val skippedLargeFiles: Int,
    val truncated: Boolean,
    val expiringDays: Int,
    val finishedAt: Instant,
) {
    fun count(kind: RadarKind) = findings.count { it.issue.kind == kind }
}

/** Finds certificate files and keystores in project content (excluded folders and libraries are skipped) and runs [RadarRules]. */
class RadarScanner(
    private val project: Project,
    expiringDays: Int,
    exclusions: List<String>,
    private val checkRevocation: Boolean = false,
    private val clientAuthNotice: Boolean = true,
) {
    private val expiringDays = Validity.normalizeExpiringDays(expiringDays)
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
        return RadarReport(
            findings.sortedWith(compareBy({ it.issue.kind.severity }, { it.issue.notAfter ?: Instant.MAX }, { it.path })),
            candidates.size - skipped,
            skipped,
            truncated,
            expiringDays,
            Instant.now(),
        )
    }

    private fun findCandidates(): Pair<List<VirtualFile>, Boolean> = ReadAction.nonBlocking<Pair<List<VirtualFile>, Boolean>> {
        val scope = GlobalSearchScope.projectScope(project)
        val files = ViewerEditorProvider.VIEWER_EXTENSIONS
            .flatMap { FilenameIndex.getAllFilesByExt(project, it, scope) }
            .plus(KeystoreFiles.NAMES.flatMap { FilenameIndex.getVirtualFilesByName(it, scope) })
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
        val keystoreType = KeystoreFiles.type(file, content)
        if (keystoreType != null) {
            val certificates = (KeystoreOpener.open(file, content, keystoreType, prompt = false) as? KeystoreResult.Opened)?.certificates
                ?: return listOf(RadarIssue(RadarKind.LOCKED_KEYSTORE, "", "Password protected: open it and tick Remember password to include it in the Radar"))
            return RadarRules.analyze(certificates, null, now, expiringDays, clientAuthNotice) + revocation(certificates)
        }
        val document = CertificateDocuments.parse(content) as? CertificateDocument.Certificates ?: return emptyList()
        val pemText = if (content.firstOrNull() == 0x30.toByte()) null else CertificateDocuments.decodePemText(content)
        return RadarRules.analyze(document.certificates, pemText, now, expiringDays, clientAuthNotice) + revocation(document.certificates)
    }

    private fun revocation(certificates: List<java.security.cert.X509Certificate>): List<RadarIssue> {
        if (!checkRevocation) return emptyList()
        return RevocationChecker.checkChain(certificates).mapIndexed { index, checked ->
            val certificate = certificates[index]
            val kind = when (checked.status) {
                RevocationStatus.REVOKED -> RadarKind.REVOKED
                RevocationStatus.GOOD -> RadarKind.REVOCATION_GOOD
                RevocationStatus.UNKNOWN ->
                    if (checked.method == RevocationMethod.NONE && PublicTlsLifetimes.isShortLivedSubscriber(certificate)) RadarKind.REVOCATION_EXEMPT
                    else RadarKind.REVOCATION_UNKNOWN
            }
            RadarIssue(kind, Validity.label(certificate), "${checked.method}: ${checked.status} — ${checked.detail}", certificate.notAfter.toInstant())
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
