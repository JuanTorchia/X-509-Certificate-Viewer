package com.architect.certviewer.model

import com.architect.certviewer.TestPki
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Duration
import java.time.Instant

class PublicTlsLifetimeTest {
    @Test
    fun `uses the SC-081 effective-date schedule`() {
        assertEquals(398, PublicTlsLifetimes.maximumDays(Instant.parse("2026-03-14T23:59:59Z")))
        assertEquals(200, PublicTlsLifetimes.maximumDays(Instant.parse("2026-03-15T00:00:00Z")))
        assertEquals(100, PublicTlsLifetimes.maximumDays(Instant.parse("2027-03-15T00:00:00Z")))
        assertEquals(47, PublicTlsLifetimes.maximumDays(Instant.parse("2029-03-15T00:00:00Z")))
    }

    @Test
    fun `counts notAfter as part of the validity period`() {
        for ((issued, maximum) in listOf("2026-03-20T00:00:00Z" to 200, "2027-03-20T00:00:00Z" to 100, "2029-03-20T00:00:00Z" to 47)) {
            val start = Instant.parse(issued)
            val end = start.plus(Duration.ofDays(maximum.toLong()))

            val longest = PublicTlsLifetimes.analyze(TestPki.certificate("edge", notBefore = start, notAfter = end.minusSeconds(1)))
            assertEquals(maximum.toLong(), longest.validityDays)
            assertTrue("$maximum days", longest.compliant)

            val oneSecondOver = PublicTlsLifetimes.analyze(TestPki.certificate("edge", notBefore = start, notAfter = end))
            assertEquals(maximum + 1L, oneSecondOver.validityDays)
            assertFalse("$maximum days and one second", oneSecondOver.compliant)
        }
    }
}
