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

    fun testTruststoresWithoutATypedExtensionOpenInTheViewer() {
        for (name in listOf("cacerts", "client.truststore", ".truststore", "debug.keystore", ".keystore")) {
            val file = binaryFile(name, byteArrayOf(0x30, 0))
            assertSame(name, CertificateFileType::class.java, file.fileType.javaClass)
            assertEquals(name, listOf(ViewerEditorProvider.EDITOR_TYPE_ID), editorTypes(file))
        }
        assertFalse(ViewerEditorProvider.EDITOR_TYPE_ID in editorTypes(textFile("cacerts.md", "# cacerts")))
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

    fun testPemWithoutCertificateStaysInTheTextEditor() {
        val withoutCertificate = mapOf(
            "privkey.pem" to TestPki.pem("PRIVATE KEY", ByteArray(48)),
            "id_ed25519.pem" to TestPki.pem("OPENSSH PRIVATE KEY", "openssh-key-v1\u0000".toByteArray()),
            "dhxparam.pem" to TestPki.pem("X9.42 DH PARAMETERS", ByteArray(48)),
            "dhparam.pem" to TestPki.pem("DH PARAMETERS", ByteArray(48)),
            "empty.crt" to "",
        )
        for ((name, text) in withoutCertificate) {
            assertFalse(name, ViewerEditorProvider.EDITOR_TYPE_ID in editorTypes(textFile(name, text)))
        }
    }

    fun testCertificateInTextExtensionsOpensInTheViewer() {
        val certificate = TestPki.certificate("text.example.test").encoded
        val pem = TestPki.pem("CERTIFICATE", certificate)
        val key = TestPki.pem("PRIVATE KEY", ByteArray(48))
        val files = listOf(
            textFile("cert.pem", pem),
            textFile("key-then-cert.pem", key + pem),
            textFile("long-preamble.pem", "# explanatory text\n".repeat(5_000) + pem),
            binaryFile("der.crt", certificate),
            // DER larger than the content sniff is accepted as before.
            binaryFile("large-der.cer", certificate + ByteArray(100_000)),
            binaryFile("powershell.pem", "\uFEFF$pem".toByteArray(Charsets.UTF_16LE)),
            binaryFile("big-endian.crt", "\uFEFF$pem".toByteArray(Charsets.UTF_16BE)),
            binaryFile("powershell.txt", "\uFEFF$pem".toByteArray(Charsets.UTF_16LE)),
            binaryFile("bundle.cer", TestPki.pkcs7(listOf(TestPki.certificate("bundle.example.test")))),
        )
        for (file in files) assertEquals(file.name, ViewerEditorProvider.EDITOR_TYPE_ID, editorTypes(file).first())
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
