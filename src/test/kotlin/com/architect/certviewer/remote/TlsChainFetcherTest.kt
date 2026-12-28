package com.architect.certviewer.remote

import com.architect.certviewer.TestPki
import com.architect.certviewer.bundle.BundleFindingCode
import com.architect.certviewer.bundle.PemBundleReview
import com.architect.certviewer.tools.CertificateTools
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Proxy
import java.net.ServerSocket
import java.time.Duration
import java.time.Instant
import java.util.concurrent.CompletableFuture
import java.util.concurrent.TimeUnit

class TlsChainFetcherTest {
    private val rootKey = TestPki.rsa(2048)
    private val intermediateKey = TestPki.rsa(2048)
    private val leafKey = TestPki.ec()
    private val root = TestPki.certificate("Fetch Test Root", key = rootKey, ca = true, serial = 1)
    private val intermediate = TestPki.certificate("Fetch Test Intermediate", key = intermediateKey, issuerCn = "Fetch Test Root", issuerKey = rootKey, ca = true, serial = 2)
    private val leaf = TestPki.certificate(
        "localhost",
        key = leafKey,
        issuerCn = "Fetch Test Intermediate",
        issuerKey = intermediateKey,
        serial = 3,
        sans = listOf("DNS:localhost", "DNS:*.example.test", "IP:127.0.0.1"),
    )

    private fun local(port: Int) = HostTarget("127.0.0.1", port)

    @Test
    fun capturesTheChainInServerOrderAndValidatesTrustAndHostname() {
        TlsServerFixture(leafKey, listOf(leaf, intermediate)).use { server ->
            val chain = TlsChainFetcher.fetch(HostTarget("localhost", server.port), null, listOf(TrustSource("test root", TlsServerFixture.trusting(root))))

            assertEquals(listOf(leaf, intermediate), chain.certificates)
            assertEquals("localhost", chain.serverName)
            assertEquals("test root", chain.trust.trustedBy)
            assertEquals("DNS:localhost", chain.hostname.matchedEntry)
            assertTrue(chain.protocol, chain.protocol.startsWith("TLSv1."))
            assertTrue(chain.cipherSuite, chain.cipherSuite.startsWith("TLS_"))
            assertNull(chain.proxy)
            assertEquals(listOf("localhost"), server.requestedServerNames)
        }
    }

    @Test
    fun capturesAnUntrustedChainAndReportsWhy() {
        TlsServerFixture(leafKey, listOf(leaf, intermediate)).use { server ->
            val chain = TlsChainFetcher.fetch(local(server.port), null, listOf(TrustSource("JDK trust store", FetchedChains.jdkTrustManager())))

            assertEquals(2, chain.certificates.size)
            assertFalse(chain.trust.trusted)
            assertTrue(chain.trust.failure!!.isNotBlank())
            // No SNI for an IP address; the IP SAN matches.
            assertNull(chain.serverName)
            assertEquals("IP:127.0.0.1", chain.hostname.matchedEntry)
            assertTrue(server.requestedServerNames.isEmpty())
        }
    }

    @Test
    fun radarReportsAChainSentWithItsPrivateRootAsUntrusted() {
        TlsServerFixture(leafKey, listOf(leaf, intermediate, root)).use { server ->
            val entry = RemoteHostEntry(local(server.port), null, null, 1)
            fun assess(source: TrustSource, now: Instant = Instant.now()) =
                RemoteHostRules.assess(entry, TlsChainFetcher.fetch(entry.target, null, listOf(source)), now)

            val untrusted = assess(TrustSource("JDK trust store", FetchedChains.jdkTrustManager()))
            assertEquals(listOf("untrusted"), untrusted.statuses)
            assertEquals(3, untrusted.urgency)
            assertEquals(listOf("OK"), assess(TrustSource("test root", TlsServerFixture.trusting(root))).statuses)
            assertEquals(listOf("expired"), assess(TrustSource("JDK trust store", FetchedChains.jdkTrustManager()), Instant.now().plus(Duration.ofDays(400))).statuses)
        }
        TlsServerFixture(leafKey, listOf(leaf, intermediate)).use { server ->
            val entry = RemoteHostEntry(local(server.port), null, null, 1)
            val chain = TlsChainFetcher.fetch(entry.target, null, listOf(TrustSource("JDK trust store", FetchedChains.jdkTrustManager())))
            assertEquals(listOf("incomplete chain"), RemoteHostRules.assess(entry, chain).statuses)
        }
    }

    @Test
    fun sendsTheGivenServerNameAndChecksTheHostnameAgainstIt() {
        TlsServerFixture(leafKey, listOf(leaf, intermediate)).use { server ->
            val matching = TlsChainFetcher.fetch(local(server.port), "api.example.test", emptyList())
            assertEquals("DNS:*.example.test", matching.hostname.matchedEntry)

            val other = TlsChainFetcher.fetch(local(server.port), "other.invalid", emptyList())
            assertFalse(other.hostname.matches)
            assertEquals(listOf("DNS:localhost", "DNS:*.example.test", "IP:127.0.0.1"), other.hostname.entries)
            assertEquals(listOf("api.example.test", "other.invalid"), server.requestedServerNames)
        }
    }

    @Test
    fun sendsAnInternationalizedServerNameInPunycode() {
        val idn = TestPki.certificate("idn", key = leafKey, sans = listOf("DNS:xn--bcher-kva.example"))
        TlsServerFixture(leafKey, listOf(idn)).use { server ->
            val chain = TlsChainFetcher.fetch(local(server.port), "bücher.example", emptyList())

            assertEquals(listOf("xn--bcher-kva.example"), server.requestedServerNames)
            assertEquals("bücher.example", chain.serverName)
            assertEquals("DNS:xn--bcher-kva.example", chain.hostname.matchedEntry)
        }
    }

    @Test
    fun connectsToAnInternationalizedHostInPunycode() {
        ServerSocket(0, 1, InetAddress.getLoopbackAddress()).use { proxyServer ->
            val requestLine = CompletableFuture.supplyAsync {
                proxyServer.accept().use { socket ->
                    val line = socket.getInputStream().bufferedReader().readLine()
                    socket.getOutputStream().write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".toByteArray())
                    line
                }
            }
            val proxy = Proxy(Proxy.Type.HTTP, InetSocketAddress(InetAddress.getLoopbackAddress(), proxyServer.localPort))
            val message = failure { TlsChainFetcher.fetch(HostTarget("bücher.example", 443), null, emptyList(), proxy, timeoutMs = 5_000) }

            assertEquals("CONNECT xn--bcher-kva.example:443 HTTP/1.1", requestLine.get(5, TimeUnit.SECONDS))
            assertTrue(message, message.contains("bücher.example:443"))
        }
    }

    @Test
    fun capturesExpiredAndSelfSignedCertificates() {
        val key = TestPki.rsa(2048)
        val expired = TestPki.certificate(
            "expired.example.test",
            key = key,
            notBefore = Instant.now().minus(Duration.ofDays(30)),
            notAfter = Instant.now().minus(Duration.ofDays(1)),
            sans = listOf("DNS:expired.example.test"),
        )
        TlsServerFixture(key, listOf(expired)).use { server ->
            val chain = TlsChainFetcher.fetch(local(server.port), "expired.example.test", listOf(TrustSource("test root", TlsServerFixture.trusting(root))))

            assertEquals(listOf(expired), chain.certificates)
            assertFalse(chain.trust.trusted)
            assertTrue(chain.hostname.matches)
        }
    }

    @Test
    fun fetchedChainFeedsTheBundleReview() {
        TlsServerFixture(leafKey, listOf(leaf, root, intermediate)).use { server ->
            val chain = TlsChainFetcher.fetch(local(server.port), null, emptyList())
            val review = PemBundleReview.review(CertificateTools.toPem(chain.certificates))
            assertEquals(listOf(BundleFindingCode.CHAIN_ORDER), review.findings.map { it.code })
        }
        TlsServerFixture(leafKey, listOf(leaf)).use { server ->
            val chain = TlsChainFetcher.fetch(local(server.port), null, emptyList())
            // A single block is not a bundle: the missing intermediate is reported only for several blocks.
            assertTrue(PemBundleReview.review(CertificateTools.toPem(chain.certificates)).findings.isEmpty())
        }
    }

    @Test
    fun timesOutWhenTheServerNeverAnswers() {
        TlsServerFixture.silentServer().use { server ->
            val message = failure { TlsChainFetcher.fetch(local(server.localPort), null, emptyList(), timeoutMs = 500) }
            assertTrue(message, message.contains("No answer from 127.0.0.1:${server.localPort}") && message.contains("0.5 seconds"))
        }
    }

    @Test
    fun explainsAPortThatDoesNotSpeakTls() {
        TlsServerFixture.plainHttpServer().use { server ->
            val message = failure { TlsChainFetcher.fetch(local(server.localPort), null, emptyList(), timeoutMs = 2_000) }
            assertTrue(message, message.contains("did not answer with TLS") || message.contains("TLS handshake with"))
        }
    }

    @Test
    fun explainsARefusedConnection() {
        val port = ServerSocket(0).use { it.localPort }
        val message = failure { TlsChainFetcher.fetch(local(port), null, emptyList(), timeoutMs = 2_000) }
        assertTrue(message, message.startsWith("Could not connect to 127.0.0.1:$port"))
    }

    @Test
    fun explainsAnUnknownHost() {
        val message = failure { TlsChainFetcher.fetch(HostTarget("does-not-exist.invalid", 443), null, emptyList(), timeoutMs = 2_000) }
        assertEquals("Unknown host does-not-exist.invalid: the name does not resolve.", message)
    }

    private fun failure(block: () -> Unit): String {
        try {
            block()
        } catch (e: FetchException) {
            return e.message!!
        }
        fail("Expected a FetchException")
        error("unreachable")
    }
}
