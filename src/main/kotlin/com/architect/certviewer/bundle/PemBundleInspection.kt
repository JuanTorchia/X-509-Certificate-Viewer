package com.architect.certviewer.bundle

import com.architect.certviewer.PemFileType
import com.architect.certviewer.X509ParserService
import com.intellij.codeInsight.daemon.HighlightDisplayKey
import com.intellij.codeInsight.intention.preview.IntentionPreviewInfo
import com.intellij.codeInspection.InspectionManager
import com.intellij.codeInspection.LocalInspectionTool
import com.intellij.codeInspection.LocalQuickFix
import com.intellij.codeInspection.ProblemDescriptor
import com.intellij.codeInspection.ProblemHighlightType
import com.intellij.openapi.editor.Document
import com.intellij.openapi.project.Project
import com.intellij.openapi.util.TextRange
import com.intellij.openapi.vfs.VfsUtilCore
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.profile.codeInspection.InspectionProjectProfileManager
import com.intellij.psi.PsiDocumentManager
import com.intellij.psi.PsiFile

object PemBundleFiles {
    /** Reviews [text] as the content of [file], using a same-named sibling when the file holds only certificates or only keys. */
    fun review(file: VirtualFile, text: String): BundleReview? {
        if (file.fileType != PemFileType || text.length > X509ParserService.MAX_CERTIFICATE_BYTES) return null
        return try {
            PemBundleReview.review(text, companion(file, text))
        } catch (e: Exception) {
            // Malformed PEM is already reported by the viewer.
            null
        }
    }

    /** The viewer banner follows the inspection switch so there is a single place to turn the review off. */
    fun isEnabled(project: Project, psiFile: PsiFile): Boolean =
        HighlightDisplayKey.find(PemBundleInspection.SHORT_NAME)?.let { key ->
            InspectionProjectProfileManager.getInstance(project).currentProfile.isToolEnabled(key, psiFile)
        } ?: true

    private fun companion(file: VirtualFile, text: String): CompanionFile? {
        val parent = file.parent ?: return null
        return PemBundleReview.companionExtensions(text).firstNotNullOfOrNull { extension ->
            parent.findChild("${file.nameWithoutExtension}.$extension")
                ?.takeIf { it != file && !it.isDirectory && it.length <= X509ParserService.MAX_CERTIFICATE_BYTES }
                ?.let { CompanionFile(it.name, VfsUtilCore.loadText(it)) }
        }
    }

    fun reorder(document: Document) {
        val reordered = PemBundleReview.review(document.text).reorderedText ?: return
        document.replaceString(0, document.textLength, reordered)
    }
}

class PemBundleInspection : LocalInspectionTool() {
    override fun checkFile(file: PsiFile, manager: InspectionManager, isOnTheFly: Boolean): Array<ProblemDescriptor>? {
        val virtualFile = file.virtualFile ?: file.originalFile.virtualFile ?: return null
        val review = PemBundleFiles.review(virtualFile, file.text) ?: return null
        return review.findings.map { finding ->
            val fixes = if (finding.code == BundleFindingCode.CHAIN_ORDER) arrayOf<LocalQuickFix>(ReorderChainFix()) else LocalQuickFix.EMPTY_ARRAY
            manager.createProblemDescriptor(
                file,
                TextRange(finding.startOffset, finding.endOffset),
                finding.message,
                when (finding.severity) {
                    BundleSeverity.ERROR -> ProblemHighlightType.GENERIC_ERROR
                    BundleSeverity.WARNING -> ProblemHighlightType.WARNING
                    BundleSeverity.INFO -> ProblemHighlightType.WEAK_WARNING
                },
                isOnTheFly,
                *fixes,
            )
        }.toTypedArray()
    }

    companion object {
        const val SHORT_NAME = "PemBundleReview"
    }
}

class ReorderChainFix : LocalQuickFix {
    override fun getFamilyName(): String = "Reorder certificate chain (leaf → intermediates → root)"

    override fun applyFix(project: Project, descriptor: ProblemDescriptor) {
        val file = descriptor.psiElement.containingFile
        val document = PsiDocumentManager.getInstance(project).getDocument(file) ?: return
        PemBundleFiles.reorder(document)
    }

    // Plain-text copies have no document to edit, so show the reordered text as a diff.
    override fun generatePreview(project: Project, previewDescriptor: ProblemDescriptor): IntentionPreviewInfo {
        val text = previewDescriptor.psiElement.containingFile.text
        val reordered = PemBundleReview.review(text).reorderedText ?: return IntentionPreviewInfo.EMPTY
        return IntentionPreviewInfo.CustomDiff(PemFileType, text, reordered)
    }
}
