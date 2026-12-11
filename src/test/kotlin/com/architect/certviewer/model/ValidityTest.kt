package com.architect.certviewer.model

import com.architect.certviewer.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import java.time.Duration
import java.time.Instant

class ValidityTest {
    private val start = Instant.parse("2026-01-01T00:00:00Z")
    private val leaf = TestPki.certificate("leaf.example.test", notBefore = start, notAfter = start.plus(Duration.ofDays(100)))
    private val root = TestPki.certificate("root.example.test", notBefore = start, notAfter = start.plus(Duration.ofDays(3650)))

    @Test
    fun validCertificateNamesItsExpiry() {
        val summary = Validity.summarize(listOf(leaf), now = start.plus(Duration.ofDays(10)))!!

        assertEquals(ValidityLevel.VALID, summary.level)
        assertEquals("Valid. \"leaf.example.test\" expires on 2026-04-11 (in 90 days).", summary.message)
    }

    @Test
    fun chainReportsTheEarliestExpiry() {
        val summary = Validity.summarize(listOf(root, leaf), now = start.plus(Duration.ofDays(10)))!!

        assertEquals("All 2 certificates are valid. Earliest expiry: \"leaf.example.test\" expires on 2026-04-11 (in 90 days).", summary.message)
    }

    @Test
    fun expiringWithinThirtyDays() {
        val summary = Validity.summarize(listOf(leaf, root), now = start.plus(Duration.ofDays(80)))!!

        assertEquals(ValidityLevel.EXPIRING, summary.level)
        assertEquals("1 of 2 certificates: expiring within 30 days. \"leaf.example.test\" expires on 2026-04-11 (in 20 days).", summary.message)
    }

    @Test
    fun freshShortLivedCertificateIsNotExpiring() {
        val sixDay = TestPki.certificate("six.example.test", notBefore = start, notAfter = start.plus(Duration.ofDays(6)))

        assertEquals(ValidityLevel.VALID, Validity.summarize(listOf(sixDay), now = start.plus(Duration.ofHours(1)))!!.level)
        assertEquals(ValidityLevel.EXPIRING, Validity.summarize(listOf(sixDay), now = start.plus(Duration.ofHours(108)))!!.level)
    }

    @Test
    fun expiredWinsOverEverythingElse() {
        val summary = Validity.summarize(listOf(leaf), now = start.plus(Duration.ofDays(105)))!!

        assertEquals(ValidityLevel.EXPIRED, summary.level)
        assertEquals("Expired: \"leaf.example.test\" expired on 2026-04-11 (5 days ago).", summary.message)
    }

    @Test
    fun notYetValid() {
        val summary = Validity.summarize(listOf(leaf), now = start.minus(Duration.ofDays(2)))!!

        assertEquals(ValidityLevel.NOT_YET_VALID, summary.level)
    }

    @Test
    fun noCertificatesNoBanner() {
        assertNull(Validity.summarize(emptyList()))
    }
}
