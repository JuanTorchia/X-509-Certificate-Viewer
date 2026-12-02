package com.architect.certviewer

import com.architect.certviewer.settings.KeystorePasswords
import com.intellij.openapi.fileEditor.ex.FileEditorProviderManager
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.testFramework.fixtures.BasePlatformTestCase

class ViewerFormatsTest : BasePlatformTestCase() {

    fun testNewCertificateExtensionsOpenInTheViewer() {
        val pem = TestPki.pem("CERTIFICATE", TestPki.certificate("formats.example.test").encoded)
        for (name in listOf("bundle.p7b", "bundle.p7c", "list.crl")) {
            assertEquals(name, ViewerEditorProvider.EDITOR_TYPE_ID, editorTypes(binaryFile(name, TestPki.pkcs7(emptyList()))).first())
        }
        for (name in listOf("request.csr", "request.req", "server.cert")) {
            assertSame(PemFileType, textFile(name, pem).fileType)
        }
    }

    fun testCertificateSavedAsTxtOrKeyIsRecognisedByContent() {
        val pem = TestPki.pem("CERTIFICATE", TestPki.certificate("sniffed.example.test").encoded)
        for (name in listOf("cert.txt", "cert.key", "CERTIFICATE")) {
            assertEquals(name, ViewerEditorProvider.EDITOR_TYPE_ID, editorTypes(textFile(name, "Exported from the portal:\n$pem")).first())
        }
        val csr = TestPki.pem("CERTIFICATE REQUEST", TestPki.csr("sniffed.example.test"))
        assertEquals(ViewerEditorProvider.EDITOR_TYPE_ID, editorTypes(textFile("request.txt", csr)).first())
    }

    fun testOrdinaryTextAndPrivateKeysStayInTheTextEditor() {
        assertFalse(ViewerEditorProvider.EDITOR_TYPE_ID in editorTypes(textFile("notes.txt", "BEGIN CERTIFICATE is just a phrase here")))
        assertFalse(ViewerEditorProvider.EDITOR_TYPE_ID in editorTypes(textFile("server.key", "-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n")))
    }

    fun testRememberedKeystorePasswordRoundTrip() {
        val keystore = binaryFile("store.p12", ByteArray(4))
        assertNull(KeystorePasswords.get(keystore))

        KeystorePasswords.remember(keystore, "changeit".toCharArray())
        assertEquals("changeit", KeystorePasswords.get(keystore)?.concatToString())

        KeystorePasswords.forget(keystore)
        assertNull(KeystorePasswords.get(keystore))
    }

    private fun editorTypes(file: VirtualFile) = FileEditorProviderManager.getInstance().getProviderList(project, file).map { it.editorTypeId }

    private fun textFile(name: String, text: String): VirtualFile = myFixture.addFileToProject(name, text).virtualFile

    private fun binaryFile(name: String, bytes: ByteArray): VirtualFile =
        myFixture.tempDirFixture.createFile(name).also { file ->
            com.intellij.openapi.application.WriteAction.runAndWait<Exception> { file.setBinaryContent(bytes) }
        }
}
