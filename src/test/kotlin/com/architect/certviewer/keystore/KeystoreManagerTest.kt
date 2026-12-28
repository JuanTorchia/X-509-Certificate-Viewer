package com.architect.certviewer.keystore

import com.architect.certviewer.TestPki
import com.architect.certviewer.tools.KeyChoice
import com.architect.certviewer.tools.SelfSignedCertificates
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.attribute.PosixFilePermissions
import java.security.KeyStore
import javax.security.auth.x500.X500Principal
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test

class KeystoreManagerTest {
    private val password = "changeit".toCharArray()

    @Test
    fun `creates mutates converts and reopens JKS and PKCS12`() {
        val pair = KeyChoice.RSA_2048.generate()
        val certificate = SelfSignedCertificates.create(pair, KeyChoice.RSA_2048, "manager.example", listOf("manager.example"), 30)
        val pem = "-----BEGIN PRIVATE KEY-----\n" + java.util.Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(pair.private.encoded) + "\n-----END PRIVATE KEY-----\n"

        val jks = KeystoreManager.create("JKS")
        jks.importPrivateKey("server", pem, certificate.encoded, password)
        jks.importCertificate("trust", certificate.encoded)
        jks.renameAlias("trust", "root")
        jks.changeEntryPassword("server", password, "new-entry".toCharArray())
        assertEquals(listOf("root", "server"), jks.entries().map { it.alias })

        val reopened = KeystoreManager.open(jks.bytes(password), password, "JKS")
        assertTrue(reopened.exportPrivateKey("server", "new-entry".toCharArray()).contains("BEGIN PRIVATE KEY"))
        val p12 = reopened.convert("PKCS12", mapOf("server" to "new-entry".toCharArray()), password)
        assertEquals(2, KeystoreManager.open(p12.bytes(password), password, "PKCS12").entries().size)
        assertArrayEquals(certificate.encoded, reopened.certificate("server").encoded)
    }

    @Test
    fun `rewriting and converting keeps trust entries chains and alias lookup`() {
        val rootKey = TestPki.rsa(2048)
        val root = TestPki.certificate("Manager Root", key = rootKey, ca = true)
        val leaf = TestPki.certificate("manager.example", issuerCn = "Manager Root", issuerKey = rootKey, serial = 2)
        val source = KeyStore.getInstance("PKCS12").apply {
            load(null, null)
            setKeyEntry("My Server", TestPki.rsaKey.private, password, arrayOf(leaf, root))
            setCertificateEntry("Corp CA", root)
        }
        val original = ByteArrayOutputStream().also { source.store(it, password) }.toByteArray()

        val manager = KeystoreManager.open(original, password, "PKCS12")
        listOf("PKCS12" to manager, "JKS" to manager.convert("JKS", mapOf("my server" to password), password)).forEach { (type, rewritten) ->
            val store = KeyStore.getInstance(type).apply { load(ByteArrayInputStream(rewritten.bytes(password)), password) }
            assertEquals(type, 2, store.size())
            assertTrue(type, store.isCertificateEntry("Corp CA"))
            assertEquals(type, listOf(leaf, root), store.getCertificateChain("My Server").toList())
        }
    }

    @Test
    fun `generates a CSR that the existing parser accepts`() {
        val store = KeystoreManager.create("PKCS12")
        val csr = store.generateCsr("request", password, KeyChoice.EC_P256, X500Principal("CN=csr.example"), listOf("csr.example"))
        val der = java.util.Base64.getMimeDecoder().decode(csr.replace(Regex("-----[^-]+-----"), ""))
        val parsed = com.architect.certviewer.model.CertificateRequests.parse(der)
        assertEquals("CN=csr.example", parsed.subject.name)
        assertTrue(parsed.signatureValid == true)
        assertEquals(listOf("DNS: csr.example"), parsed.subjectAlternativeNames)
    }

    @Test
    fun `safe write refuses silent overwrite and creates unique backup`() {
        val dir = Files.createTempDirectory("certview-safe-write")
        val target = dir.resolve("store.jks")
        Files.writeString(target, "old")
        assertTrue(runCatching { KeystoreManager.writeSafely(target, "new".toByteArray(), false) }.isFailure)
        assertEquals("old", Files.readString(target))
        val backup = KeystoreManager.writeSafely(target, "new".toByteArray(), true)
        assertEquals("old", Files.readString(backup))
        assertEquals("new", Files.readString(target))
        assertFalse(Files.exists(dir.resolve("store.jks.bak-2")))
    }

    @Test
    fun `a rewrite and its backup keep the permissions`() {
        val dir = posixDirectory()
        for (permissions in listOf("rw-------", "rw-r-----", "rw-rw-r--")) {
            val target = dir.resolve("$permissions.p12")
            Files.writeString(target, "old")
            Files.setPosixFilePermissions(target, PosixFilePermissions.fromString(permissions))
            val backup = KeystoreManager.writeSafely(target, "new".toByteArray(), true)!!
            assertEquals("new", Files.readString(target))
            assertEquals(listOf(permissions, permissions), listOf(target, backup).map(::permissions))
        }
    }

    @Test
    fun `a new file is readable only by its owner`() {
        val target = posixDirectory().resolve("server.key")
        KeystoreManager.writeSafely(target, "key".toByteArray(), false)
        assertEquals("rw-------", permissions(target))
    }

    @Test
    fun `a symbolic link stays a link and the file it points to is updated`() {
        val dir = posixDirectory()
        val real = Files.createDirectory(dir.resolve("real")).resolve("store.p12")
        Files.writeString(real, "old")
        Files.setPosixFilePermissions(real, PosixFilePermissions.fromString("rw-------"))
        val link = Files.createSymbolicLink(dir.resolve("store.p12"), Path.of("real", "store.p12"))
        val backup = KeystoreManager.writeSafely(link, "new".toByteArray(), true)!!
        assertEquals(Path.of("real", "store.p12"), Files.readSymbolicLink(link))
        assertEquals("new", Files.readString(real))
        assertEquals(dir.resolve("store.p12.bak"), backup)
        assertEquals("old", Files.readString(backup))
        assertEquals(listOf("rw-------", "rw-------"), listOf(real, backup).map(::permissions))
    }

    private fun permissions(file: Path): String = PosixFilePermissions.toString(Files.getPosixFilePermissions(file))

    private fun posixDirectory(): Path {
        assumeTrue("posix" in FileSystems.getDefault().supportedFileAttributeViews())
        return Files.createTempDirectory("certview-permissions")
    }

    @Test
    fun `keytool reads JKS and PKCS12 written by the manager`() {
        val keytool = Paths.get(System.getProperty("java.home"), "bin", if (System.getProperty("os.name").startsWith("Windows")) "keytool.exe" else "keytool")
        if (!Files.isExecutable(keytool)) return
        val pair = KeyChoice.RSA_2048.generate()
        val certificate = SelfSignedCertificates.create(pair, KeyChoice.RSA_2048, "keytool.example", listOf("keytool.example"), 30)
        val pem = "-----BEGIN PRIVATE KEY-----\n" + java.util.Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(pair.private.encoded) + "\n-----END PRIVATE KEY-----\n"
        val directory = Files.createTempDirectory("certview-keytool")
        listOf("JKS" to "jks", "PKCS12" to "p12").forEach { (type, extension) ->
            val manager = KeystoreManager.create(type).apply { importPrivateKey("server", pem, certificate.encoded, password) }
            val target = directory.resolve("store.$extension")
            Files.write(target, manager.bytes(password))
            val process = ProcessBuilder(
                keytool.toString(), "-list", "-storetype", type, "-keystore", target.toString(), "-storepass", String(password),
            ).redirectErrorStream(true).start()
            val output = process.inputStream.bufferedReader().readText()
            assertEquals(output, 0, process.waitFor())
            assertTrue(output, output.contains("server"))
        }
    }
}
