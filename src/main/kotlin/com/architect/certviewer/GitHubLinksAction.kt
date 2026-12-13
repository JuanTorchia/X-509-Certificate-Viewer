package com.architect.certviewer

import com.architect.certviewer.rating.RatingPrompt
import com.intellij.ide.BrowserUtil
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnAction
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.ui.popup.JBPopupFactory

class GitHubLinksAction : AnAction() {
    private val links = linkedMapOf(
        "Star on GitHub" to RatingPrompt.REPO_URL,
        "Report an issue" to "${RatingPrompt.REPO_URL}/issues/new/choose",
        "Ask in Discussions" to "${RatingPrompt.REPO_URL}/discussions",
    )

    override fun getActionUpdateThread() = ActionUpdateThread.BGT

    override fun actionPerformed(e: AnActionEvent) {
        JBPopupFactory.getInstance()
            .createPopupChooserBuilder(links.keys.toList())
            .setTitle("CertView X.509 on GitHub")
            .setItemChosenCallback { BrowserUtil.browse(links.getValue(it)) }
            .createPopup()
            .showInBestPositionFor(e.dataContext)
    }
}
