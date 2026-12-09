package com.architect.certviewer.revocation

import com.architect.certviewer.TestPki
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
import org.junit.Test
import java.net.InetSocketAddress
import java.time.Instant
import java.util.Date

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
}
