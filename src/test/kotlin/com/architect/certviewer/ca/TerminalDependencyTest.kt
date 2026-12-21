package com.architect.certviewer.ca

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.w3c.dom.Element
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class TerminalDependencyTest {
    @Test
    fun terminalPluginIsAnOptionalDependency() {
        val depends = descriptor("/META-INF/plugin.xml").getElementsByTagName("depends")
        val terminal = (0 until depends.length).map { depends.item(it) as Element }
            .single { it.textContent.trim() == "org.jetbrains.plugins.terminal" }

        assertEquals("true", terminal.getAttribute("optional"))
        assertEquals("certview-terminal.xml", terminal.getAttribute("config-file"))
    }

    @Test
    fun optionalConfigRegistersTheTerminalRunner() {
        val runners = descriptor("/META-INF/certview-terminal.xml").getElementsByTagName("trustCommandRunner")

        assertEquals(1, runners.length)
        assertEquals(
            "com.architect.certviewer.ca.terminal.TerminalTrustCommandRunner",
            (runners.item(0) as Element).getAttribute("implementation"),
        )
    }

    @Test
    fun onlyTheOptionalModuleUsesTerminalApis() {
        val optionalModule = File("src/main/kotlin/com/architect/certviewer/ca/terminal")
        val offenders = File("src/main/kotlin").walkTopDown()
            .filter { it.isFile && it.extension == "kt" && !it.startsWith(optionalModule) }
            .filter { file -> file.readLines().any { TERMINAL_IMPORT.containsMatchIn(it) } }
            .map { it.path }
            .toList()

        assertTrue("Terminal APIs referenced outside ${optionalModule.path}: $offenders", offenders.isEmpty())
    }

    private fun descriptor(resource: String) = javaClass.getResourceAsStream(resource).let { stream ->
        assertNotNull("Missing $resource", stream)
        stream!!.use { DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(it).documentElement }
    }

    private companion object {
        val TERMINAL_IMPORT = Regex("""^\s*import\s+(com\.intellij\.terminal|org\.jetbrains\.plugins\.terminal)\.""")
    }
}
