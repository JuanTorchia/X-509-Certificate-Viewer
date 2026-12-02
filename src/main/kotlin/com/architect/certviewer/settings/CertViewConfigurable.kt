package com.architect.certviewer.settings

import com.intellij.openapi.options.BoundConfigurable
import com.intellij.openapi.ui.DialogPanel
import com.intellij.ui.dsl.builder.bindSelected
import com.intellij.ui.dsl.builder.panel

class CertViewConfigurable : BoundConfigurable("CertView X.509") {
    override fun createPanel(): DialogPanel {
        val state = CertViewSettings.getInstance().state
        return panel {
            group("Feedback") {
                row {
                    checkBox("Occasionally ask for a JetBrains Marketplace rating (at most twice)")
                        .bindSelected(state::ratingPromptEnabled)
                }
            }
        }
    }
}
