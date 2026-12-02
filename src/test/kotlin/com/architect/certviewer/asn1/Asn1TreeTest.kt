package com.architect.certviewer.asn1

import com.architect.certviewer.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class Asn1TreeTest {
    @Test
    fun rendersTheCertificateStructure() {
        val root = Asn1Tree.build(TestPki.certificate("asn1.example.test").encoded)

        assertEquals("SEQUENCE (3 elements)", root.label)
        val labels = flatten(root)
        assertTrue(labels.contains("OBJECT IDENTIFIER 1.2.840.113549.1.1.11 (SHA256withRSA)"))
        assertTrue(labels.contains("OBJECT IDENTIFIER 2.5.4.3 (commonName)"))
        assertTrue(labels.contains("UTF8String asn1.example.test") || labels.contains("PrintableString asn1.example.test"))
        // The public key BIT STRING holds an RSA SEQUENCE, shown as a child.
        assertTrue(labels.any { it.startsWith("BIT STRING (2160 bits, encapsulates)") })
    }

    @Test
    fun decodesOids() {
        assertEquals("1.2.840.113549.1.1.11", Der.decodeOid(byteArrayOf(0x2A, 0x86.toByte(), 0x48, 0x86.toByte(), 0xF7.toByte(), 0x0D, 0x01, 0x01, 0x0B)))
        assertEquals("2.5.29.17", Der.decodeOid(byteArrayOf(0x55, 0x1D, 0x11)))
    }

    @Test
    fun rejectsTruncatedInput() {
        assertThrows(DerException::class.java) { Der.parse(byteArrayOf(0x30, 0x05, 0x02)) }
        assertThrows(DerException::class.java) { Der.parse(byteArrayOf(0x30, 0x80.toByte(), 0x00, 0x00)) }
    }

    private fun flatten(node: Asn1Node): List<String> = listOf(node.label) + node.children.flatMap(::flatten)
}
