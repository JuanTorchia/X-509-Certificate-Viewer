package com.architect.certviewer.remote

import com.intellij.codeInspection.LocalInspectionTool
import com.intellij.codeInspection.ProblemHighlightType
import com.intellij.codeInspection.ProblemsHolder
import com.intellij.psi.PsiElementVisitor
import com.intellij.psi.PsiFile

class RemoteHostsInspection : LocalInspectionTool() {
    override fun buildVisitor(holder: ProblemsHolder, isOnTheFly: Boolean): PsiElementVisitor = object : PsiElementVisitor() {
        override fun visitFile(file: PsiFile) {
            if (file.name != REMOTE_HOSTS_FILE) return
            val lines = file.text.lines()
            RemoteHostsManifestParser.parse(file.text).problems.forEach { problem ->
                val offset = lines.take(problem.line - 1).sumOf { it.length + 1 }.coerceAtMost(file.textLength)
                val element = file.findElementAt(offset.coerceAtMost((file.textLength - 1).coerceAtLeast(0))) ?: file
                holder.registerProblem(element, problem.message, ProblemHighlightType.GENERIC_ERROR_OR_WARNING)
            }
        }
    }
}
