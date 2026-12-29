package com.architect.certviewer.revocation

import com.architect.certviewer.TestPki
import com.sun.net.httpserver.HttpExchange
import com.sun.net.httpserver.HttpServer
import org.bouncycastle.asn1.ASN1ObjectIdentifier
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.cert.jcajce.JcaX509CertificateHolder
import org.bouncycastle.cert.ocsp.CertificateID
import org.bouncycastle.cert.ocsp.jcajce.JcaBasicOCSPRespBuilder
import org.bouncycastle.cert.ocsp.OCSPReq
import org.bouncycastle.cert.ocsp.OCSPRespBuilder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.operator.jcajce.JcaDigestCalculatorProviderBuilder
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.net.InetSocketAddress
import java.security.KeyPair
import java.security.cert.X509Certificate
import java.time.Duration
import java.time.Instant
import java.util.Date
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicInteger

class RevocationCheckerTest {
    @Test
    fun `prefers authenticated OCSP and falls back to a signed CRL`() {
        val issuerKey = TestPki.rsa(2048)
        val issuer = TestPki.certificate("Revocation Root", key = issuerKey, ca = true)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        val base = "http://127.0.0.1:${server.address.port}"
        try {
            lateinit var leaf: X509Certificate
            server.createContext("/ocsp") { exchange ->
                assertNull(exchange.requestHeaders.getFirst("Upgrade"))
                val id = certId(exchange)
                assertEquals(CertificateID(JcaDigestCalculatorProviderBuilder().build().get(CertificateID.HASH_SHA1), JcaX509CertificateHolder(issuer), leaf.serialNumber), id)
                exchange.reply(200, goodOcsp(id, issuer, issuerKey))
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
    fun `asks again with a SHA-256 CertID when the responder rejects SHA-1`() {
        val rejections = listOf<(HttpExchange) -> Unit>(
            { it.reply(200, OCSPRespBuilder().build(OCSPRespBuilder.UNAUTHORIZED, null).encoded) },
            { it.reply(400, ByteArray(0)) },
        )
        rejections.forEachIndexed { index, reject ->
            val hashes = mutableListOf<ASN1ObjectIdentifier>()
            val checked = checkOcspOnly(serial = 20L + index) { exchange, issuer, issuerKey ->
                val id = certId(exchange)
                hashes += id.hashAlgOID
                if (id.hashAlgOID == CertificateID.HASH_SHA1.algorithm) reject(exchange) else exchange.reply(200, goodOcsp(id, issuer, issuerKey))
            }
            assertEquals(listOf(CertificateID.HASH_SHA1.algorithm, NISTObjectIdentifiers.id_sha256), hashes)
            assertEquals(checked.detail, RevocationStatus.GOOD, checked.status)
        }
    }

    @Test
    fun `a rejected or badly signed OCSP answer is never good`() {
        val rejected = checkOcspOnly(serial = 30) { exchange, _, _ -> exchange.reply(200, OCSPRespBuilder().build(OCSPRespBuilder.UNAUTHORIZED, null).encoded) }
        assertEquals(RevocationStatus.UNKNOWN, rejected.status)
        assertTrue(rejected.detail, rejected.detail.contains("status 6"))

        val requests = AtomicInteger()
        val forged = checkOcspOnly(serial = 31) { exchange, issuer, _ ->
            requests.incrementAndGet()
            exchange.reply(200, goodOcsp(certId(exchange), issuer, TestPki.rsa(2048)))
        }
        assertEquals(RevocationStatus.UNKNOWN, forged.status)
        assertTrue(forged.detail, forged.detail.contains("signature is invalid"))
        assertEquals(1, requests.get())
    }

    @Test
    fun `finds a revoked certificate in a CRL of 50000 entries`() {
        val issuerKey = TestPki.rsa(2048)
        val issuer = TestPki.certificate("Revocation Root", key = issuerKey, ca = true)
        val crl = TestPki.crl("Revocation Root", issuerKey, revokedSerials = (100_001L..150_000L).toList()).encoded
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        try {
            server.createContext("/crl") { it.reply(200, crl) }
            server.start()
            fun check(serial: Long) = RevocationChecker.checkChain(
                listOf(TestPki.certificate("leaf.example", issuerCn = "Revocation Root", issuerKey = issuerKey, serial = serial, crlUrl = "http://127.0.0.1:${server.address.port}/crl"), issuer),
            ).first()
            assertEquals(RevocationStatus.REVOKED, check(150_000).status)
            assertEquals(RevocationStatus.GOOD, check(150_001).status)
        } finally {
            server.stop(0)
        }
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

    private fun checkOcspOnly(serial: Long, respond: (HttpExchange, X509Certificate, KeyPair) -> Unit): RevocationResult {
        val issuerKey = TestPki.rsa(2048)
        val issuer = TestPki.certificate("Revocation Root", key = issuerKey, ca = true)
        val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        try {
            server.createContext("/ocsp") { respond(it, issuer, issuerKey) }
            server.start()
            val leaf = TestPki.certificate("leaf.example", issuerCn = "Revocation Root", issuerKey = issuerKey, serial = serial, ocspUrl = "http://127.0.0.1:${server.address.port}/ocsp")
            return RevocationChecker.checkChain(listOf(leaf, issuer)).first()
        } finally {
            server.stop(0)
        }
    }

    private fun certId(exchange: HttpExchange): CertificateID =
        OCSPReq(exchange.requestBody.use { it.readAllBytes() }).requestList.single().certID

    private fun goodOcsp(id: CertificateID, issuer: X509Certificate, signingKey: KeyPair): ByteArray {
        val digests = JcaDigestCalculatorProviderBuilder().build()
        val basic = JcaBasicOCSPRespBuilder(issuer.publicKey, digests.get(CertificateID.HASH_SHA1))
            .addResponse(id, null, Date.from(Instant.now().minusSeconds(60)), Date.from(Instant.now().plusSeconds(600)), null)
            .build(JcaContentSignerBuilder("SHA256withRSA").build(signingKey.private), null, Date())
        return OCSPRespBuilder().build(OCSPRespBuilder.SUCCESSFUL, basic).encoded
    }

    private fun HttpExchange.reply(status: Int, body: ByteArray) {
        sendResponseHeaders(status, if (body.isEmpty()) -1 else body.size.toLong())
        responseBody.use { it.write(body) }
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
