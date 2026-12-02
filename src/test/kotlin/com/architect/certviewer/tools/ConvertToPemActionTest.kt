package com.architect.certviewer.tools

import com.architect.certviewer.TestPki
import com.architect.certviewer.settings.KeystorePasswords
import com.intellij.openapi.actionSystem.CommonDataKeys
import com.intellij.openapi.actionSystem.impl.SimpleDataContext
import com.intellij.openapi.application.WriteAction
import com.intellij.openapi.vfs.VfsUtilCore
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.testFramework.TestActionEvent
import com.intellij.testFramework.fixtures.BasePlatformTestCase

class ConvertToPemActionTest : BasePlatformTestCase() {
    fun testConvertsDerNextToTheSource() {
        val cert = TestPki.certificate("der.example.test")
        val der = binaryFile("certs/server.der", cert.encoded)

        run(der)

        assertEquals(CertificateTools.toPem(listOf(cert)), VfsUtilCore.loadText(der.parent.findChild("server.pem")!!))
    }

    fun testConvertsKeystoreCertificatesWithoutTheirKeys() {
        val password = "convert-test".toCharArray()
        val keyPair = KeyChoice.EC_P256.generate()
        val cert = SelfSignedCertificates.create(keyPair, KeyChoice.EC_P256, "store.example.test", listOf("store.example.test"), 30)
        val store = binaryFile("store.p12", SelfSignedCertificates.pkcs12(keyPair, cert, "store", password))
        binaryFile("store.pem", "taken".toByteArray())
        KeystorePasswords.remember(store, password)
        try {
            run(store)
        } finally {
            KeystorePasswords.forget(store)
        }

        val pem = VfsUtilCore.loadText(store.parent.findChild("store-2.pem")!!)
        assertEquals(CertificateTools.toPem(listOf(cert)), pem)
        assertFalse(pem.contains("PRIVATE KEY"))
    }

    private fun run(file: VirtualFile) {
        val context = SimpleDataContext.builder()
            .add(CommonDataKeys.PROJECT, project)
            .add(CommonDataKeys.VIRTUAL_FILE, file)
            .build()
        val action = ConvertToPemAction()
        val event = TestActionEvent.createTestEvent(action, context)
        action.update(event)
        assertTrue(event.presentation.isEnabled)
        action.actionPerformed(event)
    }

    private fun binaryFile(path: String, bytes: ByteArray): VirtualFile {
        val file = myFixture.addFileToProject(path, "").virtualFile
        WriteAction.runAndWait<Exception> { file.setBinaryContent(bytes) }
        return file
    }
}
