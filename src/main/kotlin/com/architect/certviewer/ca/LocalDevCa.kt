package com.architect.certviewer.ca

import com.architect.certviewer.asn1.Der
import com.architect.certviewer.keystore.KeystoreManager
import com.architect.certviewer.tools.CertificateTools
import com.architect.certviewer.tools.KeyChoice
import com.architect.certviewer.tools.SelfSignedCertificates
import java.io.ByteArrayInputStream
import java.net.InetAddress
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermission
import java.security.KeyPair
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.cert.X509Certificate
import java.time.Instant
import java.util.Base64
import java.util.Properties
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.PBEKeySpec

object LocalDevCa {
    const val MAX_VALIDITY_DAYS = 825
    const val DEFAULT_VALIDITY_DAYS = 397
    const val ALIAS = "certview-local-dev-ca"

    data class Paths(val directory: Path) {
        val certificate: Path = directory.resolve("certview-local-dev-ca.pem")
        val store: Path = directory.resolve("certview-local-dev-ca.p12")
        val metadata: Path = directory.resolve("certview-local-dev-ca.properties")
    }

    data class Info(val name: String, val createdAt: Instant)
    data class Issued(
        val commonName: String,
        val certificate: X509Certificate,
        val certificatePem: String,
        val privateKeyPem: String,
        val pkcs12: ByteArray,
        val jks: ByteArray,
    )

    enum class TrustStore { OS, JDK }
    enum class TrustOperation { INSTALL, UNINSTALL }

    fun defaultName(): String = "CertView Local Dev CA ${System.getProperty("user.name")}@${InetAddress.getLocalHost().hostName}"

    fun create(paths: Paths, password: CharArray, name: String = defaultName(), now: Instant = Instant.now()): Info {
        require(password.size >= 8) { "Use a password of at least 8 characters" }
        require(name.isNotBlank()) { "The CA name is required" }
        require(listOf(paths.certificate, paths.store, paths.metadata).none(Files::exists)) { "A CertView local CA already exists in ${paths.directory}" }
        Files.createDirectories(paths.directory)
        restrictDirectory(paths.directory)
        val pair = KeyChoice.RSA_3072.generate()
        val certificate = SelfSignedCertificates.createCa(pair, name, now)
        writeExclusive(paths.certificate, CertificateTools.toPem(listOf(certificate)).toByteArray(), privateFile = false)
        writeExclusive(paths.store, SelfSignedCertificates.pkcs12(pair, certificate, ALIAS, password), privateFile = true)
        val properties = Properties().apply { setProperty("name", name); setProperty("createdAt", now.toString()) }
        val metadata = java.io.ByteArrayOutputStream().also { properties.store(it, "CertView local development CA") }.toByteArray()
        writeExclusive(paths.metadata, metadata, privateFile = true)
        return Info(name, now)
    }

    fun info(paths: Paths): Info {
        val properties = Properties().apply { Files.newInputStream(paths.metadata).use(::load) }
        return Info(
            properties.getProperty("name")?.takeIf(String::isNotBlank) ?: error("The CertView local CA metadata is invalid"),
            properties.getProperty("createdAt")?.let(Instant::parse) ?: error("The CertView local CA metadata is invalid"),
        )
    }

    fun issue(
        paths: Paths,
        caPassword: CharArray,
        names: List<SelfSignedCertificates.GeneralName>,
        validityDays: Int,
        outputPassword: CharArray,
        now: Instant = Instant.now(),
    ): Issued {
        require(names.isNotEmpty()) { "At least one DNS name, wildcard, or IP address is required" }
        require(validityDays in 1..MAX_VALIDITY_DAYS) { "Validity must be between 1 and $MAX_VALIDITY_DAYS days" }
        require(outputPassword.size >= 8) { "Use a password of at least 8 characters" }
        val store = KeyStore.getInstance("PKCS12").apply { load(ByteArrayInputStream(Files.readAllBytes(paths.store)), caPassword) }
        val caCertificate = store.getCertificate(ALIAS) as? X509Certificate ?: error("The local CA certificate is missing")
        val caKey = store.getKey(ALIAS, caPassword) as? PrivateKey ?: error("The local CA private key is missing or the password is wrong")
        caCertificate.verify(caCertificate.publicKey)
        val leafChoice = KeyChoice.EC_P256
        val pair = leafChoice.generate()
        val commonName = names.first().value
        val certificate = SelfSignedCertificates.createIssued(pair, leafChoice, caCertificate, caKey, commonName, names, validityDays, now)
        certificate.verify(caCertificate.publicKey)
        val certificatePem = CertificateTools.toPem(listOf(certificate))
        val caPem = CertificateTools.toPem(listOf(caCertificate))
        val privateKeyPem = encryptedPrivateKeyPem(pair.private, outputPassword)
        val pkcs12 = chainStore("PKCS12", pair, certificate, caCertificate, commonName, outputPassword)
        val manager = KeystoreManager.create("JKS")
        manager.importPrivateKey(commonName, privateKeyPem(pair.private), (certificatePem + caPem).toByteArray(), outputPassword)
        return Issued(commonName, certificate, certificatePem, privateKeyPem, pkcs12, manager.bytes(outputPassword))
    }

    /** The UI displays this exact command and asks before running it. */
    fun trustCommand(
        store: TrustStore,
        operation: TrustOperation,
        caCertificate: Path,
        osName: String = System.getProperty("os.name"),
        javaHome: Path = Path.of(System.getProperty("java.home")),
        linuxTool: String = "update-ca-certificates",
        caName: String = defaultName(),
    ): String {
        val windows = osName.lowercase().contains("win")
        val mac = osName.lowercase().contains("mac")
        if (store == TrustStore.JDK) {
            val keytool = javaHome.resolve("bin").resolve(if (windows) "keytool.exe" else "keytool")
            val cacerts = javaHome.resolve("lib/security/cacerts")
            val action = if (operation == TrustOperation.INSTALL) {
                listOf("-importcert", "-noprompt", "-trustcacerts", "-alias", ALIAS, "-file", caCertificate.toString())
            } else listOf("-delete", "-alias", ALIAS)
            return (listOf(keytool.toString()) + action + listOf("-keystore", cacerts.toString(), "-storepass", "changeit")).joinToString(" ") { quote(it, windows) }
        }
        if (mac) return if (operation == TrustOperation.INSTALL) {
            "sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ${quote(caCertificate.toString(), false)}"
        } else "sudo security delete-certificate -c ${quote(caName, false)} /Library/Keychains/System.keychain"
        if (windows) return if (operation == TrustOperation.INSTALL) {
            "certutil -addstore -user Root ${quote(caCertificate.toString(), true)}"
        } else "certutil -delstore -user Root ${quote(caName, true)}"
        val target = if (linuxTool == "update-ca-trust") "/etc/pki/ca-trust/source/anchors/certview-local-dev-ca.pem" else "/usr/local/share/ca-certificates/certview-local-dev-ca.crt"
        return if (operation == TrustOperation.INSTALL) {
            "sudo cp ${quote(caCertificate.toString(), false)} ${quote(target, false)} && sudo $linuxTool"
        } else "sudo rm -f ${quote(target, false)} && sudo $linuxTool"
    }

    private fun chainStore(type: String, pair: KeyPair, leaf: X509Certificate, ca: X509Certificate, alias: String, password: CharArray): ByteArray {
        val store = KeyStore.getInstance(type).apply { load(null, null) }
        store.setKeyEntry(alias, pair.private, password, arrayOf(leaf, ca))
        return java.io.ByteArrayOutputStream().also { store.store(it, password) }.toByteArray()
    }

    private fun encryptedPrivateKeyPem(key: PrivateKey, password: CharArray): String {
        val salt = ByteArray(16).also(SecureRandom()::nextBytes)
        val iv = ByteArray(16).also(SecureRandom()::nextBytes)
        val iterations = 210_000
        val derived = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(PBEKeySpec(password, salt, iterations, 256)).encoded
        val encrypted = Cipher.getInstance("AES/CBC/PKCS5Padding").run {
            init(Cipher.ENCRYPT_MODE, javax.crypto.spec.SecretKeySpec(derived, "AES"), IvParameterSpec(iv))
            doFinal(key.encoded)
        }
        derived.fill(0)
        val prf = Der.sequence(Der.oid("1.2.840.113549.2.9"), Der.tlv(Der.NULL, byteArrayOf()))
        val pbkdf2 = Der.sequence(
            Der.oid("1.2.840.113549.1.5.12"),
            Der.sequence(Der.octetString(salt), Der.integer(iterations.toBigInteger()), Der.integer(32.toBigInteger()), prf),
        )
        val aes = Der.sequence(Der.oid("2.16.840.1.101.3.4.1.42"), Der.octetString(iv))
        val algorithm = Der.sequence(Der.oid("1.2.840.113549.1.5.13"), Der.sequence(pbkdf2, aes))
        return pem("ENCRYPTED PRIVATE KEY", Der.sequence(algorithm, Der.octetString(encrypted)))
    }

    private fun privateKeyPem(key: PrivateKey): String = pem("PRIVATE KEY", key.encoded)

    private fun pem(label: String, bytes: ByteArray): String =
        "-----BEGIN $label-----\n${Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(bytes)}\n-----END $label-----\n"

    private fun writeExclusive(path: Path, bytes: ByteArray, privateFile: Boolean) {
        Files.newOutputStream(path, java.nio.file.StandardOpenOption.CREATE_NEW, java.nio.file.StandardOpenOption.WRITE).use { it.write(bytes) }
        if (privateFile) runCatching { Files.setPosixFilePermissions(path, setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)) }
    }

    private fun restrictDirectory(path: Path) {
        runCatching { Files.setPosixFilePermissions(path, setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE)) }
    }

    private fun quote(value: String, windows: Boolean): String = if (windows) {
        "\"${value.replace("\"", "\\\"")}\""
    } else "'${value.replace("'", "'\"'\"'")}'"
}
