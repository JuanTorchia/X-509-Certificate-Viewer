package com.architect.certviewer.radar

import com.architect.certviewer.rating.RatingPrompt
import com.architect.certviewer.settings.CertViewSettings
import com.architect.certviewer.settings.RadarProjectSettings
import com.architect.certviewer.remote.REMOTE_HOSTS_FILE
import com.architect.certviewer.remote.RemoteHostsPanels
import com.architect.certviewer.remote.ScanRemoteHostsAction
import com.intellij.notification.NotificationAction
import com.intellij.notification.NotificationGroupManager
import com.intellij.notification.NotificationType
import com.intellij.openapi.components.Service
import com.intellij.openapi.components.service
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.progress.ProgressManager
import com.intellij.openapi.progress.Task
import com.intellij.openapi.project.DumbService
import com.intellij.openapi.project.Project
import com.intellij.openapi.project.guessProjectDir
import com.intellij.openapi.startup.ProjectActivity
import com.intellij.openapi.wm.ToolWindowManager
import com.intellij.util.messages.Topic
import java.util.concurrent.atomic.AtomicBoolean

fun interface RadarListener {
    fun reportChanged(report: RadarReport)

    companion object {
        @Topic.ProjectLevel
        val TOPIC = Topic(RadarListener::class.java, Topic.BroadcastDirection.NONE)
    }
}

/** Holds the latest Radar report for a project and runs scans in the background. */
@Service(Service.Level.PROJECT)
class CertificateRadar(private val project: Project) {
    @Volatile
    var report: RadarReport? = null
        private set

    private val running = AtomicBoolean(false)

    val isRunning: Boolean get() = running.get()

    fun scan(notify: Boolean = false, checkRevocation: Boolean = false) {
        if (!running.compareAndSet(false, true)) return
        val settings = CertViewSettings.getInstance().state
        val exclusions = RadarProjectSettings.getInstance(project).state.exclusions.toList()
        ProgressManager.getInstance().run(object : Task.Backgroundable(project, "Certificate Radar: scanning project", true) {
            override fun run(indicator: ProgressIndicator) {
                val result = RadarScanner(project, settings.expiringDays, exclusions, checkRevocation, settings.radarClientAuthNotice).scan(indicator)
                report = result
                if (!project.isDisposed) {
                    project.messageBus.syncPublisher(RadarListener.TOPIC).reportChanged(result)
                    if (notify) notifyExpiry(result, settings.expiringDays)
                }
            }

            override fun onFinished() {
                running.set(false)
            }
        })
    }

    private fun notifyExpiry(report: RadarReport, expiringDays: Int) {
        val expired = report.count(RadarKind.EXPIRED)
        val expiring = report.count(RadarKind.EXPIRING)
        if (expired == 0 && expiring == 0) return
        val parts = listOfNotNull(
            expired.takeIf { it > 0 }?.let { "$it expired" },
            expiring.takeIf { it > 0 }?.let { "$it expiring within $expiringDays days" },
        )
        NotificationGroupManager.getInstance().getNotificationGroup(RatingPrompt.NOTIFICATION_GROUP)
            .createNotification("Certificate Radar", "${parts.joinToString(" and ")} in this project.", if (expired > 0) NotificationType.WARNING else NotificationType.INFORMATION)
            .addAction(NotificationAction.createSimpleExpiring("Show findings") {
                ToolWindowManager.getInstance(project).getToolWindow(TOOL_WINDOW_ID)?.activate(null)
            })
            .notify(project)
    }

    companion object {
        const val TOOL_WINDOW_ID = "Certificate Radar"

        fun getInstance(project: Project): CertificateRadar = project.service()
    }
}

class RadarStartupActivity : ProjectActivity {
    override suspend fun execute(project: Project) {
        val state = CertViewSettings.getInstance().state
        if (!state.radarScanOnOpen && !state.remoteHostsScanOnOpen) return
        DumbService.getInstance(project).runWhenSmart {
            if (state.radarScanOnOpen) CertificateRadar.getInstance(project).scan(notify = true)
            if (state.remoteHostsScanOnOpen && project.guessProjectDir()?.findChild(REMOTE_HOSTS_FILE) != null) {
                ToolWindowManager.getInstance(project).getToolWindow(ScanRemoteHostsAction.TOOL_WINDOW_ID)?.activate {
                    RemoteHostsPanels.panel(project)?.scan()
                }
            }
        }
    }
}
