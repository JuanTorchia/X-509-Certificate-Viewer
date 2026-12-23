package com.architect.certviewer.radar

import com.architect.certviewer.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.bouncycastle.asn1.x509.KeyPurposeId
import java.time.Duration
import java.time.Instant

class RadarRulesTest {
    private val now = Instant.parse("2026-06-01T00:00:00Z")
    private val caKey = TestPki.rsa(2048)

    private fun issued(cn: String, daysLeft: Long, key: java.security.KeyPair = TestPki.rsaKey) =
        TestPki.certificate(cn, notBefore = now.minus(Duration.ofDays(365)), notAfter = now.plus(Duration.ofDays(daysLeft)), key = key, issuerCn = "Radar CA", issuerKey = caKey)

    private fun kinds(issues: List<RadarIssue>) = issues.map { it.kind }

    @Test
    fun reportsExpiredAndExpiringCertificates() {
        assertEquals(listOf(RadarKind.EXPIRED), kinds(RadarRules.analyze(listOf(issued("old", -3)), null, now, 30)))
        assertEquals(listOf(RadarKind.EXPIRING), kinds(RadarRules.analyze(listOf(issued("soon", 30)), null, now, 30)))
        assertTrue(RadarRules.analyze(listOf(issued("fine", 31)), null, now, 30).isEmpty())
        assertEquals(listOf(RadarKind.EXPIRING), kinds(RadarRules.analyze(listOf(issued("fine", 31)), null, now, 60)))
        assertTrue(RadarRules.analyze(listOf(issued("later", 61)), null, now, 60).isEmpty())
        assertEquals(listOf(RadarKind.EXPIRING), kinds(RadarRules.analyze(listOf(issued("later", 61)), null, now, 90)))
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
            notAfter = Instant.parse("2026-06-01T00:00:00Z").plus(Duration.ofDays(days)).minusSeconds(1),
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
    fun scalesTheExpiringThresholdToShortLivedCertificates() {
        fun sixDay(issuedHoursAgo: Long) = TestPki.certificate(
            "six-day.example.test",
            notBefore = now.minus(Duration.ofHours(issuedHoursAgo)),
            notAfter = now.minus(Duration.ofHours(issuedHoursAgo)).plus(Duration.ofDays(6)),
            issuerCn = "Radar CA",
            issuerKey = caKey,
        )
        assertTrue(RadarRules.analyze(listOf(sixDay(1)), null, now, 30).isEmpty())
        assertTrue(RadarRules.analyze(listOf(sixDay(60)), null, now, 30).isEmpty())
        val last = RadarRules.analyze(listOf(sixDay(108)), null, now, 30).single()
        assertEquals(RadarKind.EXPIRING, last.kind)
        assertTrue(last.message, last.message.endsWith("(in 1 days)"))
        // A 47-day certificate warns at a third of its lifetime, not at the 30-day default.
        val fortySeven = TestPki.certificate("47.example.test", notBefore = now.minus(Duration.ofDays(10)), notAfter = now.plus(Duration.ofDays(37)), issuerCn = "Radar CA", issuerKey = caKey)
        assertTrue(RadarRules.analyze(listOf(fortySeven), null, now, 30).isEmpty())
    }

    @Test
    fun notesPublicTlsCertificatesThatStillAssertClientAuth() {
        fun publicTls(issued: Instant, eku: List<KeyPurposeId>, ctLogged: Boolean = true) = TestPki.certificate(
            "public.example.test",
            notBefore = issued,
            notAfter = issued.plus(Duration.ofDays(45)),
            issuerCn = "Public CA",
            issuerKey = caKey,
            sans = listOf("DNS:public.example.test"),
            ctLogged = ctLogged,
            extendedKeyUsage = eku,
        )
        val both = listOf(KeyPurposeId.id_kp_serverAuth, KeyPurposeId.id_kp_clientAuth)

        val notice = RadarRules.analyze(listOf(publicTls(now, both)), null, now, 30).single()
        assertEquals(RadarKind.CLIENT_AUTH_NOTICE, notice.kind)
        assertEquals(RadarSeverity.INFO, notice.kind.severity)
        assertTrue(notice.message, notice.message.contains("2027-03-15 (Chrome Root Program Policy 1.8 §1.3.2)"))
        val after = Instant.parse("2027-04-01T00:00:00Z")
        val warning = RadarRules.analyze(listOf(publicTls(after, both)), null, after, 30).single()
        assertEquals(RadarKind.CLIENT_AUTH_NOT_ALLOWED, warning.kind)
        assertEquals(RadarSeverity.WARNING, warning.kind.severity)

        assertTrue(RadarRules.analyze(listOf(publicTls(now, listOf(KeyPurposeId.id_kp_serverAuth))), null, now, 30).isEmpty())
        assertTrue(RadarRules.analyze(listOf(publicTls(now, both)), null, now, 30, clientAuthNotice = false).isEmpty())
        assertTrue("private PKI is out of scope", RadarRules.analyze(listOf(publicTls(now, both, ctLogged = false)), null, now, 30).isEmpty())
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
