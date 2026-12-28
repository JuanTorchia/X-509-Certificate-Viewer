package com.architect.certviewer.tools

import com.intellij.openapi.vfs.LocalFileSystem
import com.intellij.testFramework.fixtures.BasePlatformTestCase
import java.nio.file.FileAlreadyExistsException
import java.nio.file.FileSystems
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

class OwnerOnlyFilesTest : BasePlatformTestCase() {
    private val posix = "posix" in FileSystems.getDefault().supportedFileAttributeViews()

    fun testGeneratedKeystoreIsOwnerOnlyAndItsCertificateIsNot() {
        if (!posix) return
        val directory = Files.createTempDirectory("certview-owner-only")
        val reference = Files.createFile(directory.resolve("reference"))
        val folder = LocalFileSystem.getInstance().refreshAndFindFileByNioFile(directory)!!

        val store = writeBeside(project, folder, "server", "p12", "store".toByteArray(), ownerOnly = true)
        val certificate = writeBeside(project, folder, "server", "pem", "certificate".toByteArray())

        assertEquals("rw-------", permissions(store.toNioPath()))
        assertEquals("store", Files.readString(store.toNioPath()))
        assertEquals(permissions(reference), permissions(certificate.toNioPath()))
    }

    fun testCreateIsOwnerOnlyAndNeverOverwrites() {
        val file = Files.createTempDirectory("certview-owner-only").resolve("server-key.pem")
        OwnerOnlyFiles.create(file, "key".toByteArray())
        if (posix) assertEquals("rw-------", permissions(file))
        assertThrows(FileAlreadyExistsException::class.java) { OwnerOnlyFiles.create(file, "other".toByteArray()) }
        assertEquals("key", Files.readString(file))
    }

    private fun permissions(file: Path): String = PosixFilePermissions.toString(Files.getPosixFilePermissions(file))
}
