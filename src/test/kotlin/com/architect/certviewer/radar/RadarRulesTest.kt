package com.architect.certviewer.radar

import com.architect.certviewer.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Duration
import java.time.Instant

class RadarRulesTest {
    private val now = Instant.parse("2026-06-01T00:00:00Z")
    private val caKey = TestPki.rsa(2048)

    private fun issued(cn: String, daysLeft: Long, key: java.security.KeyPair = TestPki.rsaKey) =
        TestPki.certificate(cn, notBefore = now.minus(Duration.ofDays(30)), notAfter = now.plus(Duration.ofDays(daysLeft)), key = key, issuerCn = "Radar CA", issuerKey = caKey)

    private fun kinds(issues: List<RadarIssue>) = issues.map { it.kind }

    @Test
    fun reportsExpiredAndExpiringCertificates() {
        assertEquals(listOf(RadarKind.EXPIRED), kinds(RadarRules.analyze(listOf(issued("old", -3)), null, now, 30)))
        assertEquals(listOf(RadarKind.EXPIRING), kinds(RadarRules.analyze(listOf(issued("soon", 30)), null, now, 30)))
        assertTrue(RadarRules.analyze(listOf(issued("fine", 31)), null, now, 30).isEmpty())
        assertEquals(listOf(RadarKind.EXPIRING), kinds(RadarRules.analyze(listOf(issued("fine", 31)), null, now, 60)))
    }

    @Test
    fun reportsWeakKeys() {
        val weakRsa = RadarRules.analyze(listOf(issued("rsa1024", 365, TestPki.rsa(1024))), null, now, 30).single()
        assertEquals(RadarKind.WEAK_KEY, weakRsa.kind)
        assertEquals("RSA 1024 bits is below the 2048-bit minimum", weakRsa.message)

        assertEquals(listOf(RadarKind.WEAK_KEY), kinds(RadarRules.analyze(listOf(issued("p224", 365, TestPki.bouncyCastleEc("secp224r1"))), null, now, 30)))
        assertTrue(RadarRules.analyze(listOf(issued("p256", 365, TestPki.ec())), null, now, 30).isEmpty())
    }

    @Test
    fun reportsSc081LifetimeAndAutomation() {
        fun publicTls(days: Long) = TestPki.certificate(
            "public.example.test",
            notBefore = Instant.parse("2026-06-01T00:00:00Z"),
            notAfter = Instant.parse("2026-06-01T00:00:00Z").plus(Duration.ofDays(days)),
            issuerCn = "Public CA",
            issuerKey = caKey,
            sans = listOf("DNS:public.example.test"),
            ctLogged = true,
        )

        assertEquals(listOf(RadarKind.LIFETIME_LIMIT), kinds(RadarRules.analyze(listOf(publicTls(201)), null, now, 30)))
        assertEquals(listOf(RadarKind.AUTOMATION), kinds(RadarRules.analyze(listOf(publicTls(80)), null, now, 30)))
        assertTrue(RadarRules.analyze(listOf(publicTls(47)), null, now, 30).isEmpty())
    }

    @Test
    fun reportsSelfSignedLeavesButNotRootCas() {
        val leaf = TestPki.certificate("self.example.test", notBefore = now.minus(Duration.ofDays(1)), notAfter = now.plus(Duration.ofDays(365)))
        val root = TestPki.certificate("Root CA", notBefore = now.minus(Duration.ofDays(1)), notAfter = now.plus(Duration.ofDays(3650)), ca = true)

        assertEquals(listOf(RadarKind.SELF_SIGNED), kinds(RadarRules.analyze(listOf(leaf), null, now, 30)))
        assertTrue(RadarRules.analyze(listOf(root), null, now, 30).isEmpty())
    }

    @Test
    fun reportsChainsOutOfOrderThroughTheBundleReview() {
        val root = TestPki.certificate("Radar CA", key = caKey, ca = true, notBefore = now.minus(Duration.ofDays(1)), notAfter = now.plus(Duration.ofDays(3650)))
        val leaf = issued("leaf.example.test", 365)
        val pem = TestPki.pem("CERTIFICATE", root.encoded) + TestPki.pem("CERTIFICATE", leaf.encoded)

        assertEquals(listOf(RadarKind.CHAIN_ORDER), kinds(RadarRules.analyze(listOf(root, leaf), pem, now, 30)))
        val ordered = TestPki.pem("CERTIFICATE", leaf.encoded) + TestPki.pem("CERTIFICATE", root.encoded)
        assertTrue(RadarRules.analyze(listOf(leaf, root), ordered, now, 30).isEmpty())
    }
}
