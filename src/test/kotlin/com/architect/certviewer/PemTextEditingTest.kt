package com.architect.certviewer

import com.intellij.find.FindModel
import com.intellij.find.impl.FindInProjectUtil
import com.intellij.openapi.fileEditor.FileDocumentManager
import com.intellij.openapi.fileEditor.ex.FileEditorProviderManager
import com.intellij.openapi.fileEditor.impl.text.TextEditorProvider
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import com.intellij.usageView.UsageInfo
import com.intellij.usages.FindUsagesProcessPresentation
import com.intellij.usages.UsageViewPresentation
import com.intellij.util.CommonProcessors

class PemTextEditingTest : BasePlatformTestCase() {

    fun testTextCertificateFormatsAreEditableText() {
        for (extension in listOf("pem", "crt", "cer")) {
            val file = addFile("cert.$extension", PEM)

            assertSame(PemFileType, file.fileType)
            assertFalse(file.fileType.isBinary)
            assertNotNull(FileDocumentManager.getInstance().getDocument(file))
        }
    }

    fun testTextCertificateOpensViewerFirstAndTextEditorSecond() {
        val file = addFile("cert.pem", PEM)

        val editorTypes = FileEditorProviderManager.getInstance().getProviderList(project, file).map { it.editorTypeId }

        assertEquals(listOf("x509-certificate-viewer", TextEditorProvider.getInstance().editorTypeId), editorTypes)
    }

    fun testKeystoresStayBinaryAndViewerOnly() {
        for (extension in listOf("der", "p12", "pfx", "jks", "jceks")) {
            val file = myFixture.tempDirFixture.createFile("store.$extension")

            assertSame(CertificateFileType, file.fileType)
            val editorTypes = FileEditorProviderManager.getInstance().getProviderList(project, file).map { it.editorTypeId }
            assertEquals(listOf("x509-certificate-viewer"), editorTypes)
        }
    }

    fun testFindInFilesSearchesPemContent() {
        addFile("cert.pem", PEM)
        val model = FindModel().apply {
            stringToFind = "MIIDLTCCAhWg"
            isProjectScope = true
        }
        val usages = CommonProcessors.CollectProcessor<UsageInfo>()

        FindInProjectUtil.findUsages(model, project, usages, FindUsagesProcessPresentation(UsageViewPresentation()))

        assertEquals(1, usages.results.size)
    }

    private fun addFile(name: String, text: String): VirtualFile = myFixture.addFileToProject(name, text).virtualFile

    private companion object {
        const val PEM = "-----BEGIN CERTIFICATE-----\nMIIDLTCCAhWg\n-----END CERTIFICATE-----\n"
    }
}
