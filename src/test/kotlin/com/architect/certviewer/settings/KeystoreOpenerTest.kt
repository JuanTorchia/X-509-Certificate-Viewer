package com.architect.certviewer.settings

import com.architect.certviewer.TestPki
import com.architect.certviewer.tools.CertificateSources
import com.architect.certviewer.tools.LoadResult
import com.architect.certviewer.ui.CertificateDetailView
import com.intellij.openapi.application.WriteAction
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.testFramework.PlatformTestUtil
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import com.intellij.ui.components.JBLabel
import com.intellij.util.ui.UIUtil
import java.io.ByteArrayOutputStream
import java.security.KeyStore
import javax.crypto.spec.SecretKeySpec

class KeystoreOpenerTest : BasePlatformTestCase() {
    private val password = "changeit".toCharArray()

    fun testStoresWithoutCertificatesOpenAndKeepTheRememberedPassword() {
        for ((name, content) in emptyStores()) {
            val file = binaryFile(name, content)
            KeystorePasswords.remember(file, password)
            try {
                val result = KeystoreOpener.open(file, content, type(name), prompt = false)
                assertTrue(name, result is KeystoreResult.Opened && result.certificates.isEmpty())
                assertEquals(name, "changeit", KeystorePasswords.get(file)?.concatToString())
            } finally {
                KeystorePasswords.forget(file)
            }
        }
    }

    fun testAStalePasswordIsStillForgotten() {
        val content = nokeys()
        val file = binaryFile("stale.p12", content)
        KeystorePasswords.remember(file, "old".toCharArray())

        assertSame(KeystoreResult.Cancelled, KeystoreOpener.open(file, content, "PKCS12", prompt = false))
        assertNull(KeystorePasswords.get(file))
    }

    fun testPkcs12NamedJksIsNotTakenForAnEmptyStore() {
        val content = store("PKCS12") { setCertificateEntry("ca", TestPki.certificate("CA", ca = true)) }
        val file = binaryFile("renamed.jks", content)

        assertSame(KeystoreResult.Cancelled, KeystoreOpener.open(file, content, "JKS", prompt = false))
    }

    fun testTruststoreTypeComesFromTheContent() {
        val certificate = TestPki.certificate("Truststore CA", ca = true)
        for (name in listOf("cacerts", "client.truststore", ".keystore")) {
            for (type in listOf("JKS", "JCEKS", "PKCS12")) {
                val content = store(type) { setCertificateEntry("ca", certificate) }
                val file = binaryFile("$type/$name", content)
                assertEquals("$type/$name", type, KeystoreFiles.type(file, content))
                KeystorePasswords.remember(file, password)
                try {
                    assertEquals("$type/$name", listOf(certificate), (CertificateSources.load(project, file) as LoadResult.Loaded).certificates)
                } finally {
                    KeystorePasswords.forget(file)
                }
            }
            val pem = binaryFile("PEM/$name", TestPki.pem("CERTIFICATE", certificate.encoded).toByteArray())
            assertNull(name, KeystoreFiles.type(pem, pem.contentsToByteArray()))
            assertEquals(name, listOf(certificate), (CertificateSources.load(project, pem) as LoadResult.Loaded).certificates)
        }
    }

    fun testToolsReportAStoreWithoutCertificates() {
        val result = CertificateSources.load(project, binaryFile("tool.jks", store("JKS")))

        assertEquals("tool.jks opened, but Java finds no certificates in it.", (result as LoadResult.Failed).message)
    }

    fun testViewWarnsThatJavaFindsNoCertificates() {
        val view = CertificateDetailView()
        view.displayCertificates(emptyList(), emptyKeystore = true, keystoreAlgorithms = Pkcs12AlgorithmInspector.inspect(nokeys()))
        PlatformTestUtil.dispatchAllInvocationEventsInIdeEventQueue()

        val labels = UIUtil.findComponentsOfType(view.content, JBLabel::class.java).mapNotNull { it.text }
        assertTrue(labels.toString(), labels.any { "Java finds no certificates" in it })
        assertTrue(labels.toString(), labels.any { "-jdktrust" in it })
    }

    private fun emptyStores(): Map<String, ByteArray> = mapOf(
        "nokeys.p12" to nokeys(),
        "secret-only.p12" to store("PKCS12") {
            setEntry("token", KeyStore.SecretKeyEntry(SecretKeySpec(ByteArray(32) { 1 }, "AES")), KeyStore.PasswordProtection(password))
        },
        "empty.p12" to store("PKCS12"),
        "empty.jks" to store("JKS"),
    )

    /** Written by `openssl pkcs12 -export -nokeys`. */
    private fun nokeys(): ByteArray = javaClass.getResourceAsStream("/pkcs12/nokeys.p12")!!.use { it.readBytes() }

    private fun type(name: String) = if (name.endsWith(".jks")) "JKS" else "PKCS12"

    private fun store(type: String, fill: KeyStore.() -> Unit = {}): ByteArray {
        val keystore = KeyStore.getInstance(type)
        keystore.load(null, null)
        keystore.fill()
        return ByteArrayOutputStream().also { keystore.store(it, password) }.toByteArray()
    }

    private fun binaryFile(name: String, bytes: ByteArray): VirtualFile {
        val file = myFixture.addFileToProject(name, "").virtualFile
        WriteAction.runAndWait<Exception> { file.setBinaryContent(bytes) }
        return file
    }
}
