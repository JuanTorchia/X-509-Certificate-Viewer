package com.architect.certviewer.revocation

import com.architect.certviewer.TestPki
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.bouncycastle.asn1.DERNull
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder
import org.bouncycastle.cert.ocsp.CertificateID
import org.bouncycastle.cert.ocsp.jcajce.JcaBasicOCSPRespBuilder
import org.bouncycastle.cert.ocsp.OCSPRespBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetSocketAddress
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.concurrent.Executors

class RevocationCheckerTest {
    @Test
    fun `prefers authenticated OCSP and falls back to a signed CRL`() {
        val issuerKey = TestPki.rsa(2048)
        val issuer = TestPki.certificate("Revocation Root", key = issuerKey, ca = true)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val base = "http://127.0.0.1:${server.address.port}"
        try {
            lateinit var leaf: java.security.cert.X509Certificate
            server.createContext("/ocsp") { exchange ->
                exchange.requestBody.use { it.readAllBytes() }
                val digests = JcaDigestCalculatorProviderBuilder().build()
                val id = CertificateID(digests.get(AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256, DERNull.INSTANCE)), JcaX509CertificateHolder(issuer), leaf.serialNumber)
                val basic = JcaBasicOCSPRespBuilder(issuer.publicKey, digests.get(CertificateID.HASH_SHA1))
                    .addResponse(id, null, Date.from(Instant.now().minusSeconds(60)), Date.from(Instant.now().plusSeconds(600)), null)
                    .build(JcaContentSignerBuilder("SHA256withRSA").build(issuerKey.private), null, Date())
                val body = OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, basic).encoded
                exchange.responseHeaders.add("Content-Type", "application/ocsp-response")
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            val crl = TestPki.crl("Revocation Root", issuerKey, revokedSerials = listOf(7))
            server.createContext("/crl") { exchange ->
                val body = crl.encoded
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            server.start()

            leaf = TestPki.certificate("leaf.example", issuerCn = "Revocation Root", issuerKey = issuerKey, serial = 7, ocspUrl = "$base/ocsp", crlUrl = "$base/crl")
            val ocsp = RevocationChecker.checkChain(listOf(leaf, issuer)).first()
            assertEquals(RevocationStatus.GOOD, ocsp.status)
            assertEquals(RevocationMethod.OCSP, ocsp.method)

            val crlOnly = TestPki.certificate("crl.example", issuerCn = "Revocation Root", issuerKey = issuerKey, serial = 7, crlUrl = "$base/crl")
            val revoked = RevocationChecker.checkChain(listOf(crlOnly, issuer)).first()
            assertEquals(RevocationStatus.REVOKED, revoked.status)
            assertEquals(RevocationMethod.CRL, revoked.method)
        } finally {
            server.stop(0)
        }
    }

    @Test
    fun `falls back to the CRL when the OCSP responder is down`() = assertCrlFallback(serial = 9, "Revocation endpoint returned HTTP 503.") { exchange ->
        exchange.sendResponseHeaders(503, -1)
        exchange.close()
    }

    @Test
    fun `falls back to the CRL when the OCSP responder times out`() = assertCrlFallback(serial = 10, "request timed out") { exchange ->
        Thread.sleep(8_000)
        exchange.close()
    }

    @Test
    fun `explains that short-lived certificates are exempt from publishing revocation`() {
        val issuerKey = TestPki.rsa(2048)
        val issuer = TestPki.certificate("Revocation Root", key = issuerKey, ca = true)
        val issued = Instant.now().minusSeconds(3_600)
        val sixDay = TestPki.certificate("six.example", notBefore = issued, notAfter = issued.plus(Duration.ofDays(6)), issuerCn = "Revocation Root", issuerKey = issuerKey, serial = 11)
        val exempt = RevocationChecker.checkChain(listOf(sixDay, issuer)).first()
        assertEquals(RevocationStatus.UNKNOWN, exempt.status)
        assertEquals(RevocationMethod.NONE, exempt.method)
        assertEquals(RevocationChecker.SHORT_LIVED_EXEMPT, exempt.detail)

        val eightDay = TestPki.certificate("eight.example", notBefore = issued, notAfter = issued.plus(Duration.ofDays(8)), issuerCn = "Revocation Root", issuerKey = issuerKey, serial = 12)
        assertTrue(RevocationChecker.checkChain(listOf(eightDay, issuer)).first().detail.startsWith("Certificate has neither"))
    }

    private fun assertCrlFallback(serial: Long, ocspFailure: String, ocsp: (HttpExchange) -> Unit) {
        val issuerKey = TestPki.rsa(2048)
        val issuer = TestPki.certificate("Revocation Root", key = issuerKey, ca = true)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        server.executor = Executors.newCachedThreadPool()
        val base = "http://127.0.0.1:${server.address.port}"
        try {
            server.createContext("/ocsp") { exchange -> ocsp(exchange) }
            val crl = TestPki.crl("Revocation Root", issuerKey, revokedSerials = listOf(serial))
            server.createContext("/crl") { exchange ->
                val body = crl.encoded
                exchange.sendResponseHeaders(200, body.size.toLong())
                exchange.responseBody.use { it.write(body) }
            }
            server.start()

            val leaf = TestPki.certificate("leaf.example", issuerCn = "Revocation Root", issuerKey = issuerKey, serial = serial, ocspUrl = "$base/ocsp", crlUrl = "$base/crl")
            val checked = RevocationChecker.checkChain(listOf(leaf, issuer)).first()
            assertEquals(RevocationStatus.REVOKED, checked.status)
            assertEquals(RevocationMethod.CRL, checked.method)
            assertEquals("$base/crl", checked.source)
            assertTrue(checked.detail, checked.detail.startsWith("OCSP unavailable (") && checked.detail.contains(ocspFailure) && checked.detail.contains("); CRL fallback: Revoked on "))
        } finally {
            server.stop(0)
        }
    }
}
