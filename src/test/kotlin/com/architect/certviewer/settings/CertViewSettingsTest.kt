package com.architect.certviewer.settings

import com.architect.certviewer.model.Validity
import com.intellij.util.xmlb.XmlSerializer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class CertViewSettingsTest {
    @Test
    fun defaultsToThirtyDaysAndPreservesSupportedThresholds() {
        assertEquals(30, CertViewSettingsState().expiringDays)
        listOf(30, 60, 90).forEach { days ->
            assertEquals(days, Validity.normalizeExpiringDays(days))
        }
    }

    @Test
    fun normalizesLoadedThresholdsWithoutLosingOtherSettings() {
        val settings = CertViewSettings()
        val belowRange = CertViewSettingsState().apply {
            expiringDays = 0
            radarScanOnOpen = false
            radarClientAuthNotice = false
            remoteHostsScanOnOpen = true
            ratingPromptEnabled = false
        }

        settings.loadState(belowRange)

        assertEquals(Validity.MIN_EXPIRING_DAYS, settings.state.expiringDays)
        assertFalse(settings.state.radarScanOnOpen)
        assertFalse(settings.state.radarClientAuthNotice)
        assertTrue(settings.state.remoteHostsScanOnOpen)
        assertFalse(settings.state.ratingPromptEnabled)

        settings.loadState(CertViewSettingsState().apply { expiringDays = Int.MAX_VALUE })
        assertEquals(Validity.MAX_EXPIRING_DAYS, settings.state.expiringDays)
    }

    @Test
    fun persistsThresholdAndUnrelatedSettingsTogether() {
        val original = CertViewSettingsState().apply {
            expiringDays = 90
            radarScanOnOpen = false
            remoteHostsScanOnOpen = true
        }

        val restored = XmlSerializer.deserialize(
            XmlSerializer.serialize(original),
            CertViewSettingsState::class.java,
        )

        assertEquals(90, restored.expiringDays)
        assertFalse(restored.radarScanOnOpen)
        assertTrue(restored.remoteHostsScanOnOpen)
    }
}
