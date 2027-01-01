package com.architect.certviewer.settings

import com.architect.certviewer.model.CertificateDocuments
import com.intellij.openapi.vfs.VirtualFile
import java.nio.ByteBuffer

/** Recognises keystores by file name and names the [java.security.KeyStore] type that reads them. */
object KeystoreFiles {
    /** Extensions that name their type. */
    private val TYPES = mapOf("p12" to "PKCS12", "pfx" to "PKCS12", "jks" to "JKS", "jceks" to "JCEKS")

    val EXTENSIONS = TYPES.keys + setOf("keystore", "truststore")

    /** The JDK truststore has no extension. */
    private const val CACERTS = "cacerts"

    /** Whole file names that a search by extension misses. */
    val NAMES = listOf(CACERTS, ".keystore", ".truststore")

    fun isKeystore(file: VirtualFile): Boolean = file.extension?.lowercase() in EXTENSIONS || file.name.equals(CACERTS, ignoreCase = true)

    /**
     * The type of a keystore, or null for any other file. A name such as cacerts does not tell the type, so it comes
     * from [content]; PEM text is not a keystore, because Kafka and others accept PEM truststores with these names.
     */
    fun type(file: VirtualFile, content: ByteArray): String? {
        TYPES[file.extension?.lowercase()]?.let { return it }
        if (!isKeystore(file)) return null
        return javaKeystoreType(content)
            ?: "PKCS12".takeUnless { CertificateDocuments.hasRecognisedPemBlock(CertificateDocuments.decodePemText(content)) }
    }

    /** JKS or JCEKS by magic number, null for anything else. */
    fun javaKeystoreType(content: ByteArray): String? = when {
        content.size < Int.SIZE_BYTES -> null
        else -> when (ByteBuffer.wrap(content).int) {
            0xFEEDFEED.toInt() -> "JKS"
            0xCECECECE.toInt() -> "JCEKS"
            else -> null
        }
    }
}
