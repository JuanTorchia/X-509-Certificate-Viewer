package com.architect.certviewer.settings

import com.architect.certviewer.X509ParserService
import com.architect.certviewer.ui.PasswordDialog
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.components.service
import com.intellij.openapi.vfs.VirtualFile
import java.nio.ByteBuffer
import java.security.cert.X509Certificate

sealed interface KeystoreResult {
    /** [certificates] is empty when the store opened but holds no certificate that Java can read. */
    class Opened(val certificates: List<X509Certificate>, val remembered: Boolean, val algorithms: Pkcs12Algorithms? = null) : KeystoreResult
    object Cancelled : KeystoreResult
    object WrongPassword : KeystoreResult

    /** The store's MAC cannot be verified here, so the password cannot be checked either. */
    class UnsupportedMac(val reason: String) : KeystoreResult
}

/**
 * Opens a keystore's certificates: without a password, then with a remembered one, then by asking.
 * Call off the EDT; the prompt is shown on the EDT. Passwords are zeroed after use.
 */
object KeystoreOpener {
    fun open(file: VirtualFile, content: ByteArray, type: String, prompt: Boolean = true): KeystoreResult = try {
        openChecked(file, content, type, prompt)
    } catch (e: UnsupportedPkcs12MacException) {
        KeystoreResult.UnsupportedMac(e.message ?: "Unsupported MAC")
    }

    private fun openChecked(file: VirtualFile, content: ByteArray, type: String, prompt: Boolean): KeystoreResult {
        val parser = service<X509ParserService>()
        fun tryParse(password: CharArray?) = try {
            parser.parseKeystore(content, password, type)
        } catch (e: UnsupportedPkcs12MacException) {
            throw e
        } catch (e: Exception) {
            null
        }

        // Some stores open without a password. The JDK then skips encrypted PKCS#12 certificates without failing,
        // so finding none is only an answer for JKS and JCEKS, which never encrypt them.
        val algorithms = if (type == "PKCS12") Pkcs12AlgorithmInspector.inspect(content) else null
        (tryParse(null)?.takeIf { it.isNotEmpty() || isJksOrJceks(content) } ?: tryParse(CharArray(0)))?.let { return KeystoreResult.Opened(it, remembered = false, algorithms) }

        KeystorePasswords.get(file)?.let { stored ->
            val certs = try {
                tryParse(stored)
            } finally {
                stored.fill('\u0000')
            }
            if (certs != null) return KeystoreResult.Opened(certs, remembered = true, algorithms)
            // The keystore changed its password: drop the stale entry and ask again.
            KeystorePasswords.forget(file)
        }
        if (!prompt) return KeystoreResult.Cancelled

        var password: CharArray? = null
        var remember = false
        ApplicationManager.getApplication().invokeAndWait {
            val dialog = PasswordDialog(type)
            if (dialog.showAndGet()) {
                password = dialog.getPassword()
                remember = dialog.shouldRemember()
            }
        }
        val entered = password ?: return KeystoreResult.Cancelled
        return try {
            val certs = tryParse(entered) ?: return KeystoreResult.WrongPassword
            if (remember) KeystorePasswords.remember(file, entered)
            KeystoreResult.Opened(certs, remembered = remember, algorithms)
        } finally {
            entered.fill('\u0000')
        }
    }

    // By content: the JDK also opens a PKCS#12 file named .jks.
    private fun isJksOrJceks(content: ByteArray): Boolean =
        content.size >= Int.SIZE_BYTES && ByteBuffer.wrap(content).int in JAVA_KEYSTORE_MAGICS

    private val JAVA_KEYSTORE_MAGICS = setOf(0xFEEDFEED.toInt(), 0xCECECECE.toInt())
}
