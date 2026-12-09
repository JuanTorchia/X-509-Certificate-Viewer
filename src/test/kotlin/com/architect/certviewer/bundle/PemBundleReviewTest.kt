package com.architect.certviewer.bundle

import com.architect.certviewer.bundle.BundleFindingCode.CHAIN_ORDER
import com.architect.certviewer.bundle.BundleFindingCode.KEY_ENCRYPTED
import com.architect.certviewer.bundle.BundleFindingCode.KEY_MISMATCH
import com.architect.certviewer.bundle.BundleFindingCode.MISSING_ISSUER
import com.architect.certviewer.bundle.BundleKeyFixtures.intermediate
import com.architect.certviewer.bundle.BundleKeyFixtures.intermediateKey
import com.architect.certviewer.bundle.BundleKeyFixtures.leaf
import com.architect.certviewer.bundle.BundleKeyFixtures.leafKey
import com.architect.certviewer.bundle.BundleKeyFixtures.root
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files
import java.nio.file.Path

class PemBundleReviewTest {

    // Chain fixtures: real openssl EC P-256 certificates (no keys) shared with CertView VS Code.

    @Test
    fun publicUnorderedChainExampleKeepsItsExpectedDiagnostic() {
        val text = Files.readString(Path.of("examples/certificates/unordered-chain.pem"))

        val review = PemBundleReview.review(text)

        assertEquals(listOf(CHAIN_ORDER), review.findings.map { it.code })
        assertEquals(3, Regex("-----BEGIN CERTIFICATE-----").findAll(text).count())
        assertEquals(emptyList<BundleFinding>(), PemBundleReview.review(review.reorderedText!!).findings)
    }

    @Test
    fun orderedChainHasNoFindings() {
        val review = PemBundleReview.review(fixture("ordered-chain.pem"))

        assertEquals(emptyList<BundleFinding>(), review.findings)
        assertNull(review.reorderedText)
    }

    @Test
    fun unorderedChainIsReportedAndReorderedKeepingBlocksAndHeaders() {
        val text = fixture("unordered-chain.pem")

        val review = PemBundleReview.review(text)

        val finding = review.findings.single()
        assertEquals(CHAIN_ORDER, finding.code)
        assertEquals(BundleSeverity.WARNING, finding.severity)
        assertTrue(finding.message, finding.message.contains("bundle.example.test → CertView Bundle Test Intermediate CA → CertView Bundle Test Root CA"))
        assertEquals("-----BEGIN CERTIFICATE-----", text.substring(finding.startOffset, finding.endOffset))

        val reordered = review.reorderedText!!
        assertEquals(
            listOf("subject=CN=bundle.example.test", "subject=CN=CertView Bundle Test Intermediate CA", "subject=CN=CertView Bundle Test Root CA"),
            reordered.lines().filter { it.startsWith("subject=") },
        )
        assertEquals(blocks(text).sorted(), blocks(reordered).sorted())
        assertEquals(blocks(fixture("ordered-chain.pem")), blocks(reordered))
        assertEquals(emptyList<BundleFinding>(), PemBundleReview.review(reordered).findings)
    }

    @Test
    fun leafWithRootButNoIntermediateIsMissingIssuer() {
        val text = fixture("missing-intermediate.pem")

        val finding = PemBundleReview.review(text).findings.single()

        assertEquals(MISSING_ISSUER, finding.code)
        assertEquals(BundleSeverity.INFO, finding.severity)
        assertTrue(finding.message, finding.message.contains("\"bundle.example.test\""))
        assertEquals(0, finding.startOffset)
    }

    @Test
    fun fullchainWithoutRootIsNotReported() {
        assertEquals(emptyList<BundleFinding>(), PemBundleReview.review(leaf + intermediate).findings)
    }

    @Test
    fun singleCertificateIsNotReported() {
        assertEquals(emptyList<BundleFinding>(), PemBundleReview.review(leaf).findings)
    }

    @Test
    fun unrelatedCaBundleIsNotReordered() {
        val other = BundleKeyFixtures.selfSigned("Other Root", BundleKeyFixtures.rsa())

        val review = PemBundleReview.review(root + other)

        assertEquals(emptyList<BundleFinding>(), review.findings)
        assertNull(review.reorderedText)
    }

    @Test
    fun matchingKeyInEveryFormatHasNoFindings() {
        for (key in listOf(BundleKeyFixtures.pkcs8(leafKey), BundleKeyFixtures.traditional(leafKey))) {
            assertEquals(key, emptyList<BundleFinding>(), PemBundleReview.review(leaf + intermediate + key).findings)
        }
    }

    @Test
    fun ecAndEdDsaKeysAreComparedBySpki() {
        val generators = listOf(
            { BundleKeyFixtures.ec() },
            { BundleKeyFixtures.ec("secp384r1") },
            { BundleKeyFixtures.edDsa("Ed25519") },
            { BundleKeyFixtures.edDsa("Ed448") },
        )
        for (generate in generators) {
            val pair = generate()
            val cert = BundleKeyFixtures.selfSigned("subject.example.test", pair)
            val otherCert = BundleKeyFixtures.selfSigned("other.example.test", generate())
            val keys = if (pair.private.algorithm == "EC") {
                listOf(BundleKeyFixtures.pkcs8(pair), BundleKeyFixtures.traditional(pair))
            } else {
                listOf(BundleKeyFixtures.pkcs8(pair))
            }
            for (key in keys) {
                assertEquals(key, emptyList<BundleFinding>(), PemBundleReview.review(cert + key).findings)
                // Same key type, different key: proves the public key was derived rather than skipped.
                assertEquals(key, listOf(KEY_MISMATCH), PemBundleReview.review(otherCert + key).findings.map { it.code })
            }
        }
    }

    @Test
    fun mismatchingKeyIsAnError() {
        val key = BundleKeyFixtures.pkcs8(BundleKeyFixtures.rsa())
        val text = leaf + intermediate + key

        val finding = PemBundleReview.review(text).findings.single()

        assertEquals(KEY_MISMATCH, finding.code)
        assertEquals(BundleSeverity.ERROR, finding.severity)
        assertTrue(finding.message, finding.message.contains("certificate \"keys.example.test\""))
        assertTrue(finding.message, finding.message.contains("key values mismatch"))
        assertEquals(text.indexOf("-----BEGIN PRIVATE KEY-----"), finding.startOffset)
    }

    @Test
    fun keyOfAnotherCertificateInTheFileSaysWhichOne() {
        val finding = PemBundleReview.review(leaf + intermediate + BundleKeyFixtures.pkcs8(intermediateKey)).findings.single()

        assertEquals(KEY_MISMATCH, finding.code)
        assertTrue(finding.message, finding.message.contains("It matches \"CertView Key Test Intermediate CA\" instead."))
    }

    @Test
    fun encryptedKeysAreInfoAndNotVerified() {
        for (key in listOf(BundleKeyFixtures.encryptedPkcs8(leafKey), BundleKeyFixtures.encryptedTraditional(leafKey))) {
            val finding = PemBundleReview.review(leaf + intermediate + key).findings.single()

            assertEquals(key, KEY_ENCRYPTED, finding.code)
            assertEquals(BundleSeverity.INFO, finding.severity)
        }
    }

    @Test
    fun certificateFileIsCheckedAgainstCompanionKey() {
        val companion = CompanionFile("server.key", BundleKeyFixtures.pkcs8(BundleKeyFixtures.rsa()))

        val finding = PemBundleReview.review(leaf + intermediate, companion).findings.single()

        assertEquals(KEY_MISMATCH, finding.code)
        assertTrue(finding.message, finding.message.startsWith("Private key in server.key does not match"))
        assertEquals(0, finding.startOffset)
        assertEquals(emptyList<BundleFinding>(), PemBundleReview.review(leaf, CompanionFile("server.key", BundleKeyFixtures.pkcs8(leafKey))).findings)
    }

    @Test
    fun keyFileIsCheckedAgainstCompanionCertificate() {
        val finding = PemBundleReview.review(BundleKeyFixtures.pkcs8(intermediateKey), CompanionFile("server.crt", leaf + intermediate)).findings.single()

        assertEquals(KEY_MISMATCH, finding.code)
        assertTrue(finding.message, finding.message.contains("certificate \"keys.example.test\" in server.crt"))
    }

    @Test
    fun companionLookupOnlyAppliesToCertificateOnlyOrKeyOnlyFiles() {
        assertEquals(listOf("key"), PemBundleReview.companionExtensions(leaf))
        assertEquals(listOf("crt", "pem", "cer"), PemBundleReview.companionExtensions(BundleKeyFixtures.traditional(leafKey)))
        assertEquals(emptyList<String>(), PemBundleReview.companionExtensions(leaf + BundleKeyFixtures.pkcs8(leafKey)))
    }

    @Test
    fun reorderKeepsKeyBlockAndCrlfInPlace() {
        val key = BundleKeyFixtures.pkcs8(leafKey)
        val text = (intermediate + key + leaf).replace("\n", "\r\n")

        val reordered = PemBundleReview.review(text).reorderedText!!

        assertEquals((leaf + key + intermediate).replace("\n", "\r\n"), reordered)
        assertFalse(reordered.replace("\r\n", "").contains('\n'))
    }

    @Test
    fun findingsNeverContainKeyMaterial() {
        val key = BundleKeyFixtures.pkcs8(BundleKeyFixtures.rsa())
        val keyBody = key.lines().filter { it.isNotBlank() && !it.startsWith("-----") }

        val messages = PemBundleReview.review(leaf + key).findings.joinToString { it.message }

        assertTrue(keyBody.none { messages.contains(it) })
    }

    private fun blocks(text: String): List<String> =
        Regex("-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", RegexOption.DOT_MATCHES_ALL).findAll(text).map { it.value }.toList()

    private fun fixture(name: String): String =
        javaClass.getResourceAsStream("/bundles/$name")!!.bufferedReader().readText()
}
