package com.architect.certviewer

import com.intellij.icons.AllIcons
import com.intellij.openapi.fileTypes.FileType

/**
 * Text certificate formats. Unlike [CertificateFileType] these get a document,
 * so they can be edited in the default text editor and are visible to Find in Files.
 */
object PemFileType : FileType {
    val EXTENSIONS = setOf("pem", "crt", "cer", "cert", "csr", "req")

    override fun getName() = "PEM Certificate"
    override fun getDescription() = "PEM-encoded X.509 certificate"
    override fun getDefaultExtension() = "pem"
    override fun getIcon() = AllIcons.FileTypes.Any_type
    override fun isBinary() = false
}
