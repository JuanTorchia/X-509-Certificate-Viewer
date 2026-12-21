package com.architect.certviewer.ca

import com.architect.certviewer.ca.terminal.TerminalTrustCommandRunner
import com.intellij.openapi.ide.CopyPasteManager
import com.intellij.openapi.project.Project
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import java.awt.datatransfer.DataFlavor
import java.awt.datatransfer.StringSelection

class TrustCommandsTest : BasePlatformTestCase() {
    override fun setUp() {
        super.setUp()
        CopyPasteManager.getInstance().setContents(StringSelection("unrelated"))
    }

    fun testCopiesCommandWhenTerminalIsUnavailable() {
        assertFalse(TrustCommands.canRun(emptyList()))

        val outcome = TrustCommands.dispatch(project, COMMAND, "CertView CA install", emptyList())

        assertEquals(TrustCommands.Outcome.COPIED, outcome)
        assertEquals(COMMAND, clipboard())
    }

    fun testCopiesCommandWhenTerminalApiChangedAtRuntime() {
        val missingApi = object : TrustCommandRunner {
            override fun run(project: Project, command: String, tabName: String) = throw NoSuchMethodError("createTabBuilder")
        }

        val outcome = TrustCommands.dispatch(project, COMMAND, "CertView CA install", listOf(missingApi))

        assertEquals(TrustCommands.Outcome.COPIED, outcome)
        assertEquals(COMMAND, clipboard())
    }

    fun testRunsCommandThroughTerminalWhenAvailable() {
        val sent = mutableListOf<Pair<String, String>>()
        val runner = object : TrustCommandRunner {
            override fun run(project: Project, command: String, tabName: String) { sent += command to tabName }
        }

        val outcome = TrustCommands.dispatch(project, COMMAND, "CertView CA install", listOf(runner))

        assertEquals(TrustCommands.Outcome.RAN, outcome)
        assertEquals(listOf(COMMAND to "CertView CA install"), sent)
        assertEquals("unrelated", clipboard())
    }

    fun testTerminalRunnerIsRegisteredWhenTerminalPluginIsEnabled() {
        assertTrue(TrustCommands.runners().any { it is TerminalTrustCommandRunner })
    }

    private fun clipboard(): String? = CopyPasteManager.getInstance().getContents<String>(DataFlavor.stringFlavor)

    private companion object {
        const val COMMAND = "sudo cp '/tmp/ca.pem' '/usr/local/share/ca-certificates/certview.crt' && sudo update-ca-certificates"
    }
}
