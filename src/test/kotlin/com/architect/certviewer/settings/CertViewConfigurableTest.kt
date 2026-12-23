package com.architect.certviewer.settings

import com.intellij.testFramework.fixtures.BasePlatformTestCase
import com.intellij.util.ui.UIUtil
import javax.swing.JTextField

class CertViewConfigurableTest : BasePlatformTestCase() {
    fun testApplyingThresholdChangeRefreshesRadarOnce() {
        val state = CertViewSettings.getInstance().state
        val original = state.expiringDays
        state.expiringDays = 30
        var refreshes = 0
        val configurable = CertViewConfigurable(project) { refreshes++ }

        try {
            val component = configurable.createComponent()
            val threshold = UIUtil.findComponentsOfType(component, JTextField::class.java).single()
            threshold.text = "90"

            configurable.apply()

            assertEquals(90, state.expiringDays)
            assertEquals(1, refreshes)

            configurable.apply()
            assertEquals(1, refreshes)
        } finally {
            configurable.disposeUIResources()
            state.expiringDays = original
        }
    }
}
