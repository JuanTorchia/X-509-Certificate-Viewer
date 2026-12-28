package com.architect.certviewer.keystore

import com.architect.certviewer.asn1.Der
import com.architect.certviewer.tools.CertificateTools
import com.architect.certviewer.tools.KeyChoice
import com.architect.certviewer.tools.SelfSignedCertificates
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.FileSystemException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFileAttributeView
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.PKCS8EncodedKeySpec
import java.util.Base64
import java.util.Date
import javax.security.auth.x500.X500Principal

/** Offline JCA-backed management for JKS and PKCS#12 files. Passwords are never retained. */
class KeystoreManager private constructor(val type: String, private val store: KeyStore) {
    data class Entry(val alias: String, val kind: Kind, val certificates: Int)
    enum class Kind { PRIVATE_KEY, CERTIFICATE, SECRET_KEY }

    fun entries(): List<Entry> = store.aliases().toList().sorted().map { alias ->
        val kind = when {
            store.isCertificateEntry(alias) -> Kind.CERTIFICATE
            store.entryInstanceOf(alias, KeyStore.PrivateKeyEntry::class.java) -> Kind.PRIVATE_KEY
            else -> Kind.SECRET_KEY
        }
        Entry(alias, kind, store.getCertificateChain(alias)?.size ?: if (store.getCertificate(alias) != null) 1 else 0)
    }

    fun importCertificate(alias: String, encoded: ByteArray) {
        requireNewAlias(alias)
        store.setCertificateEntry(alias, certificates(encoded).first())
    }

    fun importPrivateKey(alias: String, privateKeyPem: String, chainBytes: ByteArray, entryPassword: CharArray) {
        requireNewAlias(alias)
        val chain = certificates(chainBytes).toTypedArray()
        require(chain.isNotEmpty()) { "A private-key entry needs a certificate chain" }
        val key = parsePrivateKey(privateKeyPem)
        require(keyMatches(key, chain.first().publicKey)) { "The private key does not match the first certificate of the chain, which must be the leaf" }
        store.setKeyEntry(alias, key, entryPassword, chain)
    }

    /** Imports all certificate and private-key entries. PKCS#12 normally uses one password for both. */
    fun importPkcs12(data: ByteArray, sourcePassword: CharArray, targetEntryPassword: CharArray = sourcePassword) {
        val source = open(data, sourcePassword, "PKCS12").store
        source.aliases().toList().forEach { alias ->
            require(!store.containsAlias(alias)) { "Alias already exists: $alias" }
            if (source.isKeyEntry(alias)) {
                val key = source.getKey(alias, sourcePassword)
                store.setKeyEntry(alias, key, targetEntryPassword, source.getCertificateChain(alias))
            } else {
                store.setCertificateEntry(alias, source.getCertificate(alias))
            }
        }
    }

    fun renameAlias(oldAlias: String, newAlias: String, entryPassword: CharArray? = null) {
        require(store.containsAlias(oldAlias)) { "Alias not found: $oldAlias" }
        requireNewAlias(newAlias)
        if (store.isKeyEntry(oldAlias)) {
            requireNotNull(entryPassword) { "Entry password is required to rename a key entry" }
            store.setKeyEntry(newAlias, store.getKey(oldAlias, entryPassword), entryPassword, store.getCertificateChain(oldAlias))
        } else {
            store.setCertificateEntry(newAlias, store.getCertificate(oldAlias))
        }
        store.deleteEntry(oldAlias)
    }

    fun delete(alias: String) {
        require(store.containsAlias(alias)) { "Alias not found: $alias" }
        store.deleteEntry(alias)
    }

    fun changeEntryPassword(alias: String, oldPassword: CharArray, newPassword: CharArray) {
        require(store.isKeyEntry(alias)) { "Alias is not a key entry: $alias" }
        val key = store.getKey(alias, oldPassword)
        store.setKeyEntry(alias, key, newPassword, store.getCertificateChain(alias))
    }

    fun certificate(alias: String): X509Certificate =
        (store.getCertificate(alias) as? X509Certificate) ?: error("Alias has no X.509 certificate: $alias")

    fun exportCertificate(alias: String): String = CertificateTools.toPem(listOf(certificate(alias)))

    fun exportChain(alias: String): String = CertificateTools.toPem(
        (store.getCertificateChain(alias)?.toList() ?: listOf(store.getCertificate(alias))).filterIsInstance<X509Certificate>(),
    )

    /** Explicit UI confirmation is required before calling this unencrypted export. */
    fun exportPrivateKey(alias: String, entryPassword: CharArray): String {
        val key = store.getKey(alias, entryPassword) as? PrivateKey ?: error("Alias is not a private-key entry: $alias")
        return pem("PRIVATE KEY", key.encoded)
    }

    fun exportPkcs12(alias: String, entryPassword: CharArray, outputPassword: CharArray): ByteArray {
        val output = create("PKCS12")
        if (store.isKeyEntry(alias)) {
            output.store.setKeyEntry(alias, store.getKey(alias, entryPassword), outputPassword, store.getCertificateChain(alias))
        } else {
            output.store.setCertificateEntry(alias, store.getCertificate(alias))
        }
        return output.bytes(outputPassword)
    }

    fun convert(targetType: String, sourceEntryPasswords: Map<String, CharArray>, targetPassword: CharArray): KeystoreManager {
        val output = create(targetType)
        entries().forEach { entry ->
            when (entry.kind) {
                Kind.CERTIFICATE -> output.store.setCertificateEntry(entry.alias, store.getCertificate(entry.alias))
                Kind.PRIVATE_KEY -> {
                    val password = sourceEntryPasswords[entry.alias] ?: error("Password required for ${entry.alias}")
                    output.store.setKeyEntry(entry.alias, store.getKey(entry.alias, password), targetPassword, store.getCertificateChain(entry.alias))
                }
                Kind.SECRET_KEY -> Unit // never export or convert secret-key material
            }
        }
        return output
    }

    fun pemBundle(entryPasswords: Map<String, CharArray>, includePrivateKeys: Boolean): String = buildString {
        entries().forEach { entry ->
            if (includePrivateKeys && entry.kind == Kind.PRIVATE_KEY) {
                append(exportPrivateKey(entry.alias, entryPasswords[entry.alias] ?: error("Password required for ${entry.alias}")))
            }
            if (entry.certificates > 0) append(exportChain(entry.alias))
        }
    }

    fun generateSelfSigned(
        alias: String,
        entryPassword: CharArray,
        choice: KeyChoice,
        commonName: String,
        dnsNames: List<String>,
        validityDays: Int,
    ): X509Certificate {
        requireNewAlias(alias)
        val pair = choice.generate()
        val certificate = SelfSignedCertificates.create(pair, choice, commonName, dnsNames, validityDays)
        store.setKeyEntry(alias, pair.private, entryPassword, arrayOf(certificate))
        return certificate
    }

    /** Generates a key entry with a temporary self-signed certificate and returns its PKCS#10 CSR. */
    fun generateCsr(
        alias: String,
        entryPassword: CharArray,
        choice: KeyChoice,
        subject: X500Principal,
        dnsNames: List<String>,
        validityDays: Int = 365,
    ): String {
        requireNewAlias(alias)
        val pair = choice.generate()
        val placeholder = SelfSignedCertificates.create(pair, choice, subject.name.removePrefix("CN="), dnsNames, validityDays)
        store.setKeyEntry(alias, pair.private, entryPassword, arrayOf(placeholder))
        return csr(pair, choice, subject, dnsNames)
    }

    fun bytes(password: CharArray): ByteArray = ByteArrayOutputStream().also { store.store(it, password) }.toByteArray()

    private fun requireNewAlias(alias: String) {
        require(alias.isNotBlank()) { "Alias cannot be blank" }
        require(!store.containsAlias(alias)) { "Alias already exists: $alias" }
    }

    companion object {
        private val PEM_KEY = Regex("-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----([^-]+)-----END \\1-----")
        private val algorithms = listOf("RSA", "EC", "DSA", "Ed25519", "Ed448")

        fun create(type: String): KeystoreManager {
            require(type.uppercase() in setOf("JKS", "PKCS12")) { "Write format must be JKS or PKCS12" }
            return KeystoreManager(type.uppercase(), KeyStore.getInstance(type.uppercase()).apply { load(null, null) })
        }

        fun open(data: ByteArray, password: CharArray, type: String): KeystoreManager =
            KeystoreManager(type.uppercase(), KeyStore.getInstance(type.uppercase()).apply { load(ByteArrayInputStream(data), password) })

        /**
         * Transactional write. Overwriting requires confirmation and always creates a unique sibling backup.
         * An existing file keeps its permissions, owner and symbolic link; a new one is readable only by its owner.
         */
        fun writeSafely(target: Path, data: ByteArray, overwriteConfirmed: Boolean): Path? {
            var backup: Path? = null
            val existing = Files.exists(target)
            if (existing) {
                require(overwriteConfirmed) { "Refusing to overwrite without explicit confirmation: $target" }
                backup = uniqueBackup(target)
                Files.copy(target, backup, StandardCopyOption.COPY_ATTRIBUTES)
            }
            val destination = if (existing) target.toRealPath() else target.toAbsolutePath()
            Files.createDirectories(destination.parent)
            val temporary = Files.createTempFile(destination.parent, ".${destination.fileName}.", ".tmp")
            try {
                Files.write(temporary, data)
                if (existing && !copyOwnerAndPermissions(destination, temporary)) {
                    // Only a privileged user can give a file away, so a file owned by someone else is rewritten in place.
                    Files.delete(temporary)
                    rewriteInPlace(destination, data, backup!!)
                    return backup
                }
                try {
                    Files.move(temporary, destination, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
                } catch (_: java.nio.file.AtomicMoveNotSupportedException) {
                    Files.move(temporary, destination, StandardCopyOption.REPLACE_EXISTING)
                }
            } catch (failure: Exception) {
                Files.deleteIfExists(temporary)
                throw failure
            }
            return backup
        }

        /** Returns false when the current user may not assign the owner or group. */
        private fun copyOwnerAndPermissions(from: Path, to: Path): Boolean {
            val source = Files.getFileAttributeView(from, PosixFileAttributeView::class.java)?.readAttributes() ?: return true
            val view = Files.getFileAttributeView(to, PosixFileAttributeView::class.java)
            val own = view.readAttributes()
            try {
                if (own.owner() != source.owner()) view.setOwner(source.owner())
                if (own.group() != source.group()) view.setGroup(source.group())
            } catch (_: FileSystemException) {
                return false
            }
            view.setPermissions(source.permissions())
            return true
        }

        private fun rewriteInPlace(destination: Path, data: ByteArray, backup: Path) {
            try {
                FileChannel.open(destination, StandardOpenOption.WRITE).use { channel ->
                    val buffer = ByteBuffer.wrap(data)
                    while (buffer.hasRemaining()) channel.write(buffer)
                    channel.truncate(data.size.toLong())
                }
            } catch (failure: IOException) {
                runCatching { Files.write(destination, Files.readAllBytes(backup)) }.onFailure(failure::addSuppressed)
                throw failure
            }
        }

        private fun uniqueBackup(target: Path): Path = generateSequence(1) { it + 1 }
            .map { target.resolveSibling(target.fileName.toString() + if (it == 1) ".bak" else ".bak-$it") }
            .first { !Files.exists(it) }

        private fun certificates(data: ByteArray): List<X509Certificate> =
            CertificateFactory.getInstance("X.509").generateCertificates(ByteArrayInputStream(data)).filterIsInstance<X509Certificate>()

        private fun parsePrivateKey(pemText: String): PrivateKey {
            val match = PEM_KEY.find(pemText) ?: error("Expected an unencrypted PEM private key")
            val type = match.groupValues[1]
            val raw = Base64.getMimeDecoder().decode(match.groupValues[2])
            val pkcs8 = when (type) {
                "PRIVATE KEY" -> raw
                "RSA PRIVATE KEY" -> Der.sequence(
                    Der.integer(BigInteger.ZERO),
                    Der.sequence(Der.oid("1.2.840.113549.1.1.1"), Der.tlv(Der.NULL, byteArrayOf())),
                    Der.octetString(raw),
                )
                "EC PRIVATE KEY" -> {
                    val curve = Der.parse(raw).children().firstOrNull { it.isContext(0) }?.content
                        ?: error("EC private key does not name its curve")
                    Der.sequence(Der.integer(BigInteger.ZERO), Der.sequence(Der.oid("1.2.840.10045.2.1"), curve), Der.octetString(raw))
                }
                else -> error("Unsupported private key type: $type")
            }
            return algorithms.firstNotNullOfOrNull { runCatching { KeyFactory.getInstance(it).generatePrivate(PKCS8EncodedKeySpec(pkcs8)) }.getOrNull() }
                ?: error("Unsupported private key algorithm")
        }

        /** The JCA derives no public key from a private one, so the certificate has to verify a signature made with the key. */
        private fun keyMatches(key: PrivateKey, publicKey: PublicKey): Boolean {
            val algorithm = when (key.algorithm) {
                "RSA" -> "SHA256withRSA"
                "EC" -> "SHA256withECDSA"
                "DSA" -> "SHA256withDSA"
                else -> key.algorithm
            }
            val message = "CertView key check".toByteArray()
            val signature = Signature.getInstance(algorithm).run { initSign(key); update(message); sign() }
            return try {
                Signature.getInstance(algorithm).run { initVerify(publicKey); update(message); verify(signature) }
            } catch (_: GeneralSecurityException) {
                false // The certificate holds another key type, curve or size.
            }
        }

        private fun csr(pair: KeyPair, choice: KeyChoice, subject: X500Principal, dnsNames: List<String>): String {
            val extensions = if (dnsNames.isEmpty()) byteArrayOf() else {
                val san = SelfSignedCertificates.subjectAltName(dnsNames.map(SelfSignedCertificates::parseGeneralName))
                val extensionRequest = Der.sequence(Der.oid("1.2.840.113549.1.9.14"), Der.tlv(Der.SET, Der.sequence(san)))
                extensionRequest
            }
            val info = Der.sequence(Der.integer(BigInteger.ZERO), subject.encoded, pair.public.encoded, Der.tlv(Der.CONTEXT or 0x20, extensions))
            val signature = Signature.getInstance(choice.signatureAlgorithm).run { initSign(pair.private); update(info); sign() }
            val algorithm = Der.sequence(
                *listOfNotNull(Der.oid(choice.signatureOid), Der.tlv(Der.NULL, byteArrayOf()).takeIf { choice.isRsa }).toTypedArray(),
            )
            return pem("CERTIFICATE REQUEST", Der.sequence(info, algorithm, Der.bitString(signature)))
        }

        private fun pem(label: String, der: ByteArray): String =
            "-----BEGIN $label-----\n${Base64.getMimeEncoder(64, "\n".toByteArray()).encodeToString(der)}\n-----END $label-----\n"
    }
}
