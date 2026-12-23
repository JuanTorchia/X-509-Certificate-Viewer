package com.architect.certviewer.settings

import com.architect.certviewer.model.Validity
import com.architect.certviewer.radar.CertificateRadar
import com.intellij.openapi.options.BoundConfigurable
import com.intellij.openapi.project.Project
import com.intellij.openapi.project.ProjectManager
import com.intellij.openapi.ui.DialogPanel
import com.intellij.ui.dsl.builder.Align
import com.intellij.ui.dsl.builder.bindIntText
import com.intellij.ui.dsl.builder.bindSelected
import com.intellij.ui.dsl.builder.bindText
import com.intellij.ui.dsl.builder.panel
import com.intellij.ui.dsl.builder.rows

class CertViewConfigurable internal constructor(
    private val project: Project,
    private val refreshRadar: () -> Unit,
) : BoundConfigurable("CertView X.509") {
    constructor(project: Project) : this(
        project,
        {
            ProjectManager.getInstance().openProjects.forEach {
                CertificateRadar.getInstance(it).refreshAfterExpiryThresholdChange()
            }
        },
    )

    override fun createPanel(): DialogPanel {
        val state = CertViewSettings.getInstance().state
        state.expiringDays = Validity.normalizeExpiringDays(state.expiringDays)
        val radar = RadarProjectSettings.getInstance(project).state
        return panel {
            group("Certificate Radar") {
                row("Expiry warning threshold:") {
                    intTextField(Validity.MIN_EXPIRING_DAYS..Validity.MAX_EXPIRING_DAYS).bindIntText(state::expiringDays)
                    label("days")
                }.comment("Flags certificates expiring within this many days in project scans, findings, and notifications. The viewer validity banner uses the same threshold. Enter 1–3650; default: 30.")
                row {
                    checkBox("Scan the project when it opens and notify about expired or expiring certificates")
                        .bindSelected(state::radarScanOnOpen)
                }
                row {
                    checkBox("Note public TLS certificates that assert both serverAuth and clientAuth")
                        .bindSelected(state::radarClientAuthNotice)
                        .comment("Chrome Root Program Policy 1.8 (§1.3.2) requires serverAuth-only certificates issued from 2027-03-15: informational before that date, a warning after it.")
                }
                row {
                    label("Excluded paths for this project (glob patterns relative to the project directory, one per line):")
                }
                row {
                    textArea()
                        .rows(4)
                        .align(Align.FILL)
                        .bindText(
                            { radar.exclusions.joinToString("\n") },
                            { text -> radar.exclusions = text.lines().map(String::trim).filter(String::isNotEmpty).toMutableList() },
                        )
                        .comment("For example <code>build/**</code> or <code>**/test-fixtures/**</code>.")
                }
            }
            group("Remote Hosts Radar") {
                row {
                    checkBox("Scan certview-hosts.yaml when the project opens")
                        .bindSelected(state::remoteHostsScanOnOpen)
                        .comment("Disabled by default because it creates outbound TLS connections. Scans are direct and send no application data.")
                }
            }
            group("Feedback") {
                row {
                    checkBox("Occasionally ask for a JetBrains Marketplace rating (at most twice)")
                        .bindSelected(state::ratingPromptEnabled)
                }
            }
        }
    }

    override fun apply() {
        val state = CertViewSettings.getInstance().state
        val previousExpiringDays = Validity.normalizeExpiringDays(state.expiringDays)
        super.apply()
        state.expiringDays = Validity.normalizeExpiringDays(state.expiringDays)
        if (state.expiringDays != previousExpiringDays) refreshRadar()
    }
}
