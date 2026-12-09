package com.architect.certviewer.model

import org.junit.Assert.assertEquals
import org.junit.Test
import java.time.Instant

class PublicTlsLifetimeTest {
    @Test
    fun `uses the SC-081 effective-date schedule`() {
        assertEquals(398, PublicTlsLifetimes.maximumDays(Instant.parse("2026-03-14T23:59:59Z")))
        assertEquals(200, PublicTlsLifetimes.maximumDays(Instant.parse("2026-03-15T00:00:00Z")))
        assertEquals(100, PublicTlsLifetimes.maximumDays(Instant.parse("2027-03-15T00:00:00Z")))
        assertEquals(47, PublicTlsLifetimes.maximumDays(Instant.parse("2029-03-15T00:00:00Z")))
    }
}
