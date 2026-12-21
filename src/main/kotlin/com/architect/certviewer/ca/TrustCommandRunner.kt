package com.architect.certviewer.ca

import com.intellij.openapi.project.Project

/** Runs a trust store command in an interactive shell. Provided only when the Terminal plugin is enabled. */
interface TrustCommandRunner {
    fun run(project: Project, command: String, tabName: String)
}
