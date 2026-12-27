package com.architect.certviewer

import org.junit.Assert.assertEquals
import java.io.File

/** Command-line tools for interoperability tests; null when the machine does not have them. */
object TestTools {
    private val suffix = if (System.getProperty("os.name").startsWith("Windows")) ".exe" else ""

    val keytool: String? = File(System.getProperty("java.home"), "bin/keytool$suffix").takeIf(File::canExecute)?.path
    val openssl: String? = System.getenv("PATH").orEmpty().split(File.pathSeparator).map { File(it, "openssl$suffix") }.firstOrNull(File::canExecute)?.path

    fun run(vararg command: String): String {
        val (exitCode, output) = execute(*command)
        assertEquals("${command.joinToString(" ")}\n$output", 0, exitCode)
        return output
    }

    fun execute(vararg command: String): Pair<Int, String> {
        val errors = File.createTempFile("certview-tool", ".log")
        try {
            val process = ProcessBuilder(*command).redirectError(errors).start()
            process.outputStream.close()
            val output = process.inputStream.bufferedReader().readText()
            val exitCode = process.waitFor()
            return exitCode to if (exitCode == 0) output else output + errors.readText()
        } finally {
            errors.delete()
        }
    }
}
