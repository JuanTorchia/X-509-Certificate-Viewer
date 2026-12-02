package com.architect.certviewer.model

import com.architect.certviewer.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CertificateRequestsTest {
    @Test
    fun readsSubjectKeyAndSubjectAlternativeNames() {
        val request = CertificateRequests.parse(TestPki.csr("api.example.test", dnsNames = listOf("api.example.test", "www.example.test")))

        assertEquals("CN=api.example.test", request.subject.name)
        assertEquals("RSA 2048 bits", PublicKeys.describe(request.publicKey!!))
        assertEquals("SHA256withRSA", request.signatureAlgorithm)
        assertEquals(true, request.signatureValid)
        assertEquals(listOf("DNS: api.example.test", "DNS: www.example.test"), request.subjectAlternativeNames)
    }

    @Test
    fun readsEcRequestsWithoutExtensions() {
        val request = CertificateRequests.parse(TestPki.csr("ec.example.test", key = TestPki.ec()))

        assertEquals("EC 256 bits", PublicKeys.describe(request.publicKey!!))
        assertEquals("SHA256withECDSA", request.signatureAlgorithm)
        assertEquals(true, request.signatureValid)
        assertTrue(request.subjectAlternativeNames.isEmpty())
    }

    @Test
    fun reportsATamperedSignature() {
        val der = TestPki.csr("tampered.example.test")
        der[der.size - 1] = (der[der.size - 1].toInt() xor 0x01).toByte()

        assertFalse(CertificateRequests.parse(der).signatureValid!!)
    }
}
