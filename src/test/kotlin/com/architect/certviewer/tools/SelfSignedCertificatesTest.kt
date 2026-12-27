package com.architect.certviewer.tools

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayInputStream
import java.security.KeyStore
import java.time.Duration
import java.time.Instant

class SelfSignedCertificatesTest {
    @Test
    fun createsAVerifiableServerCertificateForEveryKeyChoice() {
        val now = Instant.parse("2026-12-02T12:00:00Z")
        for (choice in KeyChoice.entries) {
            val keyPair = choice.generate()
            val cert = SelfSignedCertificates.create(keyPair, choice, "dev, local", listOf("localhost", "*.dev.example.test"), 90, now)

            cert.verify(keyPair.public)
            assertEquals("CN=dev\\, local", cert.subjectX500Principal.name)
            assertEquals(cert.subjectX500Principal, cert.issuerX500Principal)
            assertEquals(choice.signatureAlgorithm, cert.sigAlgName)
            assertEquals(now.plus(Duration.ofDays(90)), cert.notAfter.toInstant())
            assertEquals(listOf("localhost", "*.dev.example.test"), cert.subjectAlternativeNames.map { it[1] })
            assertEquals(-1, cert.basicConstraints)
            assertEquals(listOf("1.3.6.1.5.5.7.3.1"), cert.extendedKeyUsage)
            assertTrue(cert.keyUsage[0])
            assertEquals(choice.isRsa, cert.keyUsage[2])
            assertTrue(cert.criticalExtensionOIDs.containsAll(setOf("2.5.29.19", "2.5.29.15")))
            assertTrue(cert.serialNumber.signum() > 0)
        }
    }

    @Test
    fun usesGeneralizedTimeFrom2050() {
        val choice = KeyChoice.EC_P256
        val cert = SelfSignedCertificates.create(choice.generate(), choice, "far.example.test", emptyList(), 3650, Instant.parse("2045-01-01T00:00:00Z"))

        assertEquals(Instant.parse("2054-12-30T00:00:00Z"), cert.notAfter.toInstant())
        assertTrue(cert.subjectAlternativeNames.isNullOrEmpty())
    }

    @Test
    fun keepsThePrivateKeyOnlyInsideThePasswordProtectedPkcs12() {
        val choice = KeyChoice.RSA_2048
        val keyPair = choice.generate()
        val cert = SelfSignedCertificates.create(keyPair, choice, "store.example.test", listOf("store.example.test"), 30)
        val password = "generated-test".toCharArray()

        val store = KeyStore.getInstance("PKCS12").apply { load(ByteArrayInputStream(SelfSignedCertificates.pkcs12(keyPair, cert, "store", password)), password) }

        assertArrayEquals(keyPair.private.encoded, store.getKey("store", password).encoded)
        assertEquals(cert, store.getCertificate("store"))
        assertFalse(CertificateTools.toPem(listOf(cert)).contains("PRIVATE KEY"))
    }

    @Test
    fun validatesDnsNames() {
        for (name in listOf("localhost", "api.example.test", "*.example.test", "xn--bcher-kva.example")) assertTrue(name, SelfSignedCertificates.isValidDnsName(name))
        for (name in listOf("", "-bad.example", "a..b", "spaces here", "*.*.example", "ünicode.example", "10.0.0.256")) assertFalse(name, SelfSignedCertificates.isValidDnsName(name))
    }
}
