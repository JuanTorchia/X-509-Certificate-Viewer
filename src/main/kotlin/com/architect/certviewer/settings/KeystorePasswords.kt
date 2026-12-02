package com.architect.certviewer.settings

import com.intellij.credentialStore.CredentialAttributes
import com.intellij.credentialStore.Credentials
import com.intellij.credentialStore.generateServiceName
import com.intellij.ide.passwordSafe.PasswordSafe
import com.intellij.openapi.vfs.VirtualFile

/**
 * Keystore passwords the user asked to remember. They live only in the IDE password safe, keyed by file path.
 * Call off the EDT: the safe may be backed by the OS keychain.
 */
object KeystorePasswords {
    fun get(file: VirtualFile): CharArray? = PasswordSafe.instance.get(attributes(file))?.password?.toCharArray()

    fun remember(file: VirtualFile, password: CharArray) {
        PasswordSafe.instance.set(attributes(file), Credentials(null, password))
    }

    fun forget(file: VirtualFile) {
        PasswordSafe.instance.set(attributes(file), null)
    }

    private fun attributes(file: VirtualFile) = CredentialAttributes(generateServiceName("CertView X.509", "keystore:${file.path}"))
}
