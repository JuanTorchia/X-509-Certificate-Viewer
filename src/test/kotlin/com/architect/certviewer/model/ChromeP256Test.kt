package com.architect.certviewer.model

import com.architect.certviewer.radar.RadarKind
import com.architect.certviewer.radar.RadarRules
import com.architect.certviewer.remote.FetchedChain
import com.architect.certviewer.remote.HostTarget
import com.architect.certviewer.remote.HostnameVerdict
import com.architect.certviewer.remote.RemoteHostEntry
import com.architect.certviewer.remote.RemoteHostRules
import com.architect.certviewer.remote.TrustVerdict
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.time.Instant

class ChromeP256Test {
    private val now = Instant.parse("2027-01-01T00:00:00Z")

    private fun chain(name: String): List<X509Certificate> =
        requireNotNull(javaClass.getResourceAsStream("/chrome-p256/$name")) { name }.use { stream ->
            CertificateFactory.getInstance("X.509").generateCertificates(stream).map { it as X509Certificate }
        }

    private val anchors = chain("public-root-p384.pem")

    private fun summary(dependencies: List<P256CaDependency>) = dependencies.map { Triple(it.index, it.caName, it.inChain) }

    @Test
    fun flagsAPublicChainWithAP256IntermediateButNotTheP256Leaf() {
        assertEquals(listOf(Triple(1, "CertView Test Issuing CA p256", true)), summary(ChromeP256.dependencies(chain("p256-intermediate-chain.pem"), anchors)))
    }

    @Test
    fun rsaAndP384IntermediatesAreNotFlagged() {
        assertTrue(ChromeP256.dependencies(chain("rsa-intermediate-chain.pem"), anchors).isEmpty())
        assertTrue(ChromeP256.dependencies(chain("p384-intermediate-chain.pem"), anchors).isEmpty())
    }

    @Test
    fun privateChainsAreNotFlagged() {
        assertTrue(ChromeP256.dependencies(chain("p256-intermediate-chain.pem"), emptyList()).isEmpty())
        assertTrue(ChromeP256.dependencies(chain("p256-intermediate-chain.pem")).isEmpty())
    }

    @Test
    fun aP256RootOutsideTheFileIsReportedOnTheCertificateItIssued() {
        val (leaf, intermediate) = chain("p256-intermediate-chain.pem")
        assertEquals(listOf(Triple(0, "CertView Test Issuing CA p256", false)), summary(ChromeP256.dependencies(listOf(leaf), listOf(intermediate))))
        assertTrue(ChromeP256.dependencies(listOf(intermediate), listOf(intermediate)).isEmpty())
    }

    @Test
    fun aP256RootAddsTheWindowsDateAndAnIntermediateDoesNot() {
        val (leaf, intermediate) = chain("p256-intermediate-chain.pem")
        val root = ChromeP256.dependencies(listOf(leaf), listOf(intermediate)).single()
        val subordinate = ChromeP256.dependencies(listOf(leaf, intermediate), anchors).single()
        fun at(dependency: P256CaDependency, date: String): Pair<Boolean, String> {
            val instant = Instant.parse(date)
            return ChromeP256.enforced(dependency, instant) to ChromeP256.message(dependency, instant).substringAfter("key: ").substringBefore(" reject")
        }
        val browsers = "2027-03-15 Chrome 164 and Microsoft Edge"
        assertEquals(false to "Windows stops trusting P-256 roots on 2027-02-23, and from $browsers", at(root, "2027-02-22T23:59:59Z"))
        assertEquals(true to "Windows stopped trusting P-256 roots on 2027-02-23, and from $browsers", at(root, "2027-02-23T00:00:00Z"))
        assertEquals(true to "Windows stopped trusting P-256 roots on 2027-02-23, and since $browsers", at(root, "2027-03-15T00:00:00Z"))
        assertEquals(false to "from $browsers", at(subordinate, "2027-02-23T00:00:00Z"))
        assertEquals(true to "since $browsers", at(subordinate, "2027-03-15T00:00:00Z"))

        fun radar(date: String) = RadarRules.analyze(listOf(leaf), null, Instant.parse(date), 30, anchors = listOf(intermediate)).filter { it.kind.title == ChromeP256.STATUS }.map { it.kind }
        assertEquals(listOf(RadarKind.P256_CA), radar("2027-02-22T00:00:00Z"))
        assertEquals(listOf(RadarKind.P256_CA_REJECTED), radar("2027-02-23T00:00:00Z"))
    }

    @Test
    fun theRealGoogleTrustServicesWe1ChainIsFlaggedAgainstTheJdkRoots() {
        assertEquals(listOf(1 to "WE1"), ChromeP256.dependencies(chain("cloudflare-chain.pem")).map { it.index to it.caName })
    }

    @Test
    fun radarWarnsBeforeTheEnforcementDateAndErrsAfterIt() {
        val before = RadarRules.analyze(chain("p256-intermediate-chain.pem"), null, now, 30, anchors = anchors).filter { it.kind.title == ChromeP256.STATUS }
        assertEquals(listOf(RadarKind.P256_CA to "CertView Test Issuing CA p256"), before.map { it.kind to it.certificate })
        assertTrue(before.single().message.contains("Chrome 164"))
        val after = RadarRules.analyze(chain("p256-intermediate-chain.pem"), null, Instant.parse("2027-03-15T00:00:00Z"), 30, anchors = anchors)
        assertEquals(listOf(RadarKind.P256_CA_REJECTED), after.filter { it.kind.title == ChromeP256.STATUS }.map { it.kind })
        assertTrue(RadarRules.analyze(chain("p384-intermediate-chain.pem"), null, now, 30, anchors = anchors).none { it.kind.title == ChromeP256.STATUS })
    }

    @Test
    fun remoteHostCheckReportsTheP256Ca() {
        fun assess(name: String, roots: List<X509Certificate>): List<String> {
            val entry = RemoteHostEntry(HostTarget("p256.example.test", 443), null, null, 1)
            val certificates = chain(name)
            val fetched = FetchedChain(entry.target, "p256.example.test", certificates, "TLSv1.3", "test", TrustVerdict("test", null), HostnameVerdict("p256.example.test", "DNS:p256.example.test", emptyList()), null)
            return RemoteHostRules.assess(entry, fetched, now, roots).statuses
        }
        assertTrue(ChromeP256.STATUS in assess("p256-intermediate-chain.pem", anchors))
        assertFalse(ChromeP256.STATUS in assess("rsa-intermediate-chain.pem", anchors))
        assertFalse(ChromeP256.STATUS in assess("p256-intermediate-chain.pem", emptyList()))
    }
}
