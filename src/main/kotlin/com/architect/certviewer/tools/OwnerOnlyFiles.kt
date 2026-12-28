package com.architect.certviewer.tools

import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermissions

/** Files that hold private keys. File systems without POSIX permissions keep their own defaults. */
internal object OwnerOnlyFiles {
    private val permissions = PosixFilePermissions.fromString("rw-------")

    fun create(file: Path, bytes: ByteArray) {
        if (Files.getFileAttributeView(file.parent, PosixFileAttributeView::class.java) == null) Files.createFile(file)
        else Files.createFile(file, PosixFilePermissions.asFileAttribute(permissions))
        Files.write(file, bytes)
    }

    fun restrict(file: Path) {
        Files.getFileAttributeView(file, PosixFileAttributeView::class.java)?.setPermissions(permissions)
    }
}
