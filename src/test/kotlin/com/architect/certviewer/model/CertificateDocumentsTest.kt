package com.architect.certviewer.model

import com.architect.certviewer.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class CertificateDocumentsTest {
    private val leaf = TestPki.certificate("leaf.example.test", issuerCn = "CertView Test CA", serial = 2)
    private val root = TestPki.certificate("CertView Test CA")

    @Test
    fun readsDerAndPemCertificates() {
        assertSubjects(listOf("CN=leaf.example.test"), CertificateDocuments.parse(leaf.encoded))
        val pem = TestPki.pem("CERTIFICATE", leaf.encoded) + TestPki.pem("CERTIFICATE", root.encoded)
        assertSubjects(listOf("CN=leaf.example.test", "CN=CertView Test CA"), CertificateDocuments.parse(pem.toByteArray()))
    }

    @Test
    fun readsPkcs7InDerAndPem() {
        val p7b = TestPki.pkcs7(listOf(leaf, root))
        assertSubjects(listOf("CN=leaf.example.test", "CN=CertView Test CA"), CertificateDocuments.parse(p7b))
        assertSubjects(listOf("CN=leaf.example.test", "CN=CertView Test CA"), CertificateDocuments.parse(TestPki.pem("PKCS7", p7b).toByteArray()))
    }

    @Test
    fun readsCertificateRequests() {
        val csr = TestPki.csr("request.example.test", dnsNames = listOf("request.example.test"))
        for (content in listOf(csr, TestPki.pem("CERTIFICATE REQUEST", csr).toByteArray(), TestPki.pem("NEW CERTIFICATE REQUEST", csr).toByteArray())) {
            val document = CertificateDocuments.parse(content) as CertificateDocument.Requests
            assertEquals("CN=request.example.test", document.requests.single().subject.name)
        }
    }

    @Test
    fun readsRevocationLists() {
        val crl = TestPki.crl(revokedSerials = listOf(7, 8))
        for (content in listOf(crl.encoded, TestPki.pem("X509 CRL", crl.encoded).toByteArray())) {
            val document = CertificateDocuments.parse(content) as CertificateDocument.RevocationLists
            assertEquals(2, document.crls.single().revokedCertificates.size)
        }
    }

    @Test
    fun ignoresPrivateKeysAndUnrelatedText() {
        assertNull(CertificateDocuments.parse("just some notes".toByteArray()))
        assertNull(CertificateDocuments.parse("-----BEGIN PRIVATE KEY-----\nMIIB\n-----END PRIVATE KEY-----\n".toByteArray()))
        assertNull(CertificateDocuments.parse(byteArrayOf(0x30, 0x03, 0x02, 0x01, 0x00)))
    }

    @Test
    fun sniffsPemHeaders() {
        assertTrue(CertificateDocuments.hasRecognisedPemBlock("notes\n-----BEGIN CERTIFICATE-----\nabc"))
        assertTrue(CertificateDocuments.hasRecognisedPemBlock("-----BEGIN X509 CRL-----"))
        assertFalse(CertificateDocuments.hasRecognisedPemBlock("-----BEGIN RSA PRIVATE KEY-----"))
    }

    private fun assertSubjects(expected: List<String>, document: CertificateDocument?) {
        val certificates = (document as CertificateDocument.Certificates).certificates
        assertEquals(expected, certificates.map { it.subjectX500Principal.name })
    }
}
