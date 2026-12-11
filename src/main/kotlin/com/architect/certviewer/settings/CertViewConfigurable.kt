package com.architect.certviewer.settings

import com.intellij.openapi.options.BoundConfigurable
import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.DialogPanel
import com.intellij.ui.dsl.builder.Align
import com.intellij.ui.dsl.builder.bindIntText
import com.intellij.ui.dsl.builder.bindSelected
import com.intellij.ui.dsl.builder.bindText
import com.intellij.ui.dsl.builder.panel
import com.intellij.ui.dsl.builder.rows

class CertViewConfigurable(private val project: Project) : BoundConfigurable("CertView X.509") {
    override fun createPanel(): DialogPanel {
        val state = CertViewSettings.getInstance().state
        val radar = RadarProjectSettings.getInstance(project).state
        return panel {
            group("Expiry") {
                row("Warn about certificates expiring within:") {
                    intTextField(1..3650).bindIntText(state::expiringDays)
                    label("days")
                }.comment("Used by the validity banner in the viewer and by the Certificate Radar.")
            }
            group("Certificate Radar") {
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
}
