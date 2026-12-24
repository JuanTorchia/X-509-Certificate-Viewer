package com.architect.certviewer.model

import com.architect.certviewer.TestPki
import com.architect.certviewer.X509ParserService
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
    fun readsUtf16PemWithByteOrderMark() {
        val pem = TestPki.pem("CERTIFICATE", leaf.encoded) + TestPki.pem("CERTIFICATE", root.encoded)
        for (charset in listOf(Charsets.UTF_16LE, Charsets.UTF_16BE)) {
            val content = "\uFEFF$pem".toByteArray(charset)
            assertEquals(pem, CertificateDocuments.decodePemText(content))
            assertSubjects(listOf("CN=leaf.example.test", "CN=CertView Test CA"), CertificateDocuments.parse(content))
        }
        assertNull(CertificateDocuments.parse(byteArrayOf(0xFF.toByte(), 0xFE.toByte())))
        assertNull(CertificateDocuments.parse(byteArrayOf(0xFF.toByte())))
        assertNull(CertificateDocuments.parse(ByteArray(0)))
    }

    @Test
    fun readsPkcs7UnderEveryPemLabel() {
        val p7b = TestPki.pkcs7(listOf(leaf, root))
        for (label in listOf("PKCS7", "CMS", "PKCS #7 SIGNED DATA", "CERTIFICATE CHAIN")) {
            val pem = TestPki.pem(label, p7b)
            assertSubjects(listOf("CN=leaf.example.test", "CN=CertView Test CA"), CertificateDocuments.parse(pem.toByteArray()))
            assertTrue(label, CertificateDocuments.hasRecognisedPemBlock(pem))
        }
    }

    @Test
    fun readsOpenSslCmsPemOutput() {
        // openssl cms -sign -stream -nodetach -outform PEM: BEGIN CMS around BER indefinite-length SignedData.
        val cms = requireNotNull(javaClass.getResourceAsStream("/pkcs7/cms-label.pem")) { "cms-label.pem" }.use { it.readBytes() }
        val document = CertificateDocuments.parse(cms) as CertificateDocument.Certificates
        assertEquals(setOf("CN=CMS Signer", "C=US,O=CertView Tests,CN=Test CA"), document.certificates.map { it.subjectX500Principal.name }.toSet())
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
    fun readsRevocationListsLargerThanTheCertificateLimit() {
        val crl = TestPki.crl(revokedSerials = (1L..60_000L).toList())
        assertTrue(crl.encoded.size > X509ParserService.MAX_CERTIFICATE_BYTES)
        assertNull(CertificateDocuments.parse(crl.encoded))
        val limit = X509ParserService.maxDocumentBytes("crl")
        for (content in listOf(crl.encoded, TestPki.pem("X509 CRL", crl.encoded).toByteArray())) {
            val document = CertificateDocuments.parse(content, limit) as CertificateDocument.RevocationLists
            assertEquals(60_000, document.crls.single().revokedCertificates.size)
        }
    }

    @Test
    fun crlLimitIsLargerAndBounded() {
        assertEquals(X509ParserService.MAX_CRL_BYTES, X509ParserService.maxDocumentBytes("CRL"))
        assertEquals(X509ParserService.MAX_CERTIFICATE_BYTES, X509ParserService.maxDocumentBytes("pem"))
        assertEquals(X509ParserService.MAX_CERTIFICATE_BYTES, X509ParserService.maxDocumentBytes(null))
        assertTrue(X509ParserService.MAX_CRL_BYTES in (X509ParserService.MAX_CERTIFICATE_BYTES + 1)..(32 * 1024 * 1024))
        assertNull(CertificateDocuments.parse(ByteArray(X509ParserService.MAX_CRL_BYTES + 1) { 0x30 }, X509ParserService.MAX_CRL_BYTES))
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

    @Test
    fun readsTrustedCertificateWithoutItsTrustSettings() {
        val trusted = CertificateDocuments.parse(interop("trusted-certificate.pem")) as CertificateDocument.Certificates
        val plain = CertificateDocuments.parse(interop("brainpool.pem")) as CertificateDocument.Certificates
        assertEquals(plain.certificates, trusted.certificates)
        assertSubjects(listOf("CN=leaf.example.test"), CertificateDocuments.parse(TestPki.pem("TRUSTED CERTIFICATE", leaf.encoded).toByteArray()))
    }

    @Test
    fun readsBrainpoolRsaPssEd25519AndEd448Certificates() {
        assertSubjects(
            listOf("CN=ed25519.example", "CN=brainpool.example", "CN=rsa-pss.example", "CN=ed448.example"),
            CertificateDocuments.parse(interop("mixed-algorithms.pem")),
        )
    }

    @Test
    fun readsBundlesLargerThanOneHundredCertificates() {
        val bundle = String(interop("brainpool.pem")).repeat(150).toByteArray()
        assertEquals(150, (CertificateDocuments.parse(bundle) as CertificateDocument.Certificates).certificates.size)
    }

    @Test
    fun skipsAnUnreadableCertificateAndKeepsTheRest() {
        val broken = "-----BEGIN CERTIFICATE-----\nMAMCAQA=\n-----END CERTIFICATE-----\n"
        val text = String(interop("brainpool.pem")) + broken + String(interop("rsa-pss.pem"))
        assertSubjects(listOf("CN=brainpool.example", "CN=rsa-pss.example"), CertificateDocuments.parse(text.toByteArray()))
    }

    @Test
    fun keepsUtf8NamesEveryCommonNameAndNegativeSerials() {
        val netlock = (CertificateDocuments.parse(interop("netlock-arany-class-gold.pem")) as CertificateDocument.Certificates).certificates.single()
        assertTrue(netlock.subjectX500Principal.name.startsWith("CN=NetLock Arany (Class Gold) Főtanúsítvány,OU=Tanúsítványkiadók"))
        val named = (CertificateDocuments.parse(interop("utf8-names.pem")) as CertificateDocument.Certificates).certificates.single()
        assertEquals("L=São Paulo,OU=Señal & Co.,O=Ñandú S.A.,CN=www.ñandú.example,CN=Müñoz", named.subjectX500Principal.name)
        assertEquals("-3039", named.serialNumber.toString(16).uppercase())
    }

    private fun interop(name: String): ByteArray = requireNotNull(javaClass.getResourceAsStream("/interop/$name")) { name }.use { it.readBytes() }

    private fun assertSubjects(expected: List<String>, document: CertificateDocument?) {
        val certificates = (document as CertificateDocument.Certificates).certificates
        assertEquals(expected, certificates.map { it.subjectX500Principal.name })
    }
}
