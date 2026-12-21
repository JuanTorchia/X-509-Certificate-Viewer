package com.architect.certviewer.ca.terminal

import com.architect.certviewer.ca.TrustCommandRunner
import com.intellij.openapi.project.Project
import com.intellij.terminal.frontend.toolwindow.TerminalToolWindowTabsManager

class TerminalTrustCommandRunner : TrustCommandRunner {
    override fun run(project: Project, command: String, tabName: String) {
        TerminalToolWindowTabsManager.getInstance(project)
            .createTabBuilder()
            .workingDirectory(project.basePath ?: System.getProperty("user.dir"))
            .tabName(tabName)
            .requestFocus(true)
            .deferSessionStartUntilUiShown(true)
            .createTab()
            .view
            .createSendTextBuilder()
            .shouldExecute()
            .send(command)
    }
}
