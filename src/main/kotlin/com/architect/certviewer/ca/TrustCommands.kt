package com.architect.certviewer.ca

import com.intellij.openapi.extensions.ExtensionPointName
import com.intellij.openapi.ide.CopyPasteManager
import com.intellij.openapi.project.Project
import java.awt.datatransfer.StringSelection

object TrustCommands {
    enum class Outcome { RAN, COPIED }

    private val EP_NAME = ExtensionPointName<TrustCommandRunner>("com.architect.certviewer.trustCommandRunner")

    fun runners(): List<TrustCommandRunner> = EP_NAME.extensionList

    fun canRun(runners: List<TrustCommandRunner> = runners()) = runners.isNotEmpty()

    fun dispatch(project: Project, command: String, tabName: String, runners: List<TrustCommandRunner> = runners()): Outcome {
        val runner = runners.firstOrNull() ?: return copy(command)
        return try {
            runner.run(project, command, tabName)
            Outcome.RAN
        } catch (_: LinkageError) {
            // The Terminal API is experimental; if it changed in this IDE build, hand the command to the user instead.
            copy(command)
        }
    }

    private fun copy(command: String): Outcome {
        CopyPasteManager.getInstance().setContents(StringSelection(command))
        return Outcome.COPIED
    }
}
