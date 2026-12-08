package com.architect.certviewer.remote

import com.intellij.icons.AllIcons
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.progress.ProgressIndicator
import com.intellij.openapi.progress.Task
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.Project
import com.intellij.openapi.project.guessProjectDir
import com.intellij.openapi.wm.ToolWindowManager
import com.intellij.ui.ScrollPaneFactory
import com.intellij.ui.components.JBLabel
import com.intellij.ui.table.TableView
import com.intellij.util.ui.ColumnInfo
import com.intellij.util.ui.JBUI
import com.intellij.util.ui.ListTableModel
import java.awt.BorderLayout
import java.time.LocalTime
import java.time.format.DateTimeFormatter
import javax.swing.JPanel

class RemoteHostsPanel(private val project: Project) : JPanel(BorderLayout()) {
    private val model = ListTableModel<RemoteHostResult>(
        column("Host") { it.entry.label?.let { label -> "$label (${it.entry.target.display})" } ?: it.entry.target.display },
        column("Subject") { it.subject },
        column("Issuer") { it.issuer },
        column("Days") { it.daysToExpiry?.toString() ?: "—" },
        column("Status") { it.error?.let { error -> "scan failed: $error" } ?: it.statuses.joinToString(", ") },
    )
    private val table = TableView(model)
    private val status = JBLabel("Use Tools | CertView | Scan Hosts to scan $REMOTE_HOSTS_FILE").apply { border = JBUI.Borders.empty(6, 8) }

    init {
        table.setShowGrid(false)
        add(status, BorderLayout.NORTH)
        add(ScrollPaneFactory.createScrollPane(table), BorderLayout.CENTER)
    }

    fun scan() {
        status.text = "Scanning remote hosts…"
        object : Task.Backgroundable(project, "CertView: scanning remote hosts", true) {
            private var results: List<RemoteHostResult> = emptyList()
            private var message: String? = null

            override fun run(indicator: ProgressIndicator) {
                val file = project.guessProjectDir()?.findChild(REMOTE_HOSTS_FILE)
                if (file == null) {
                    message = "Create $REMOTE_HOSTS_FILE in the project root"
                    return
                }
                val manifest = RemoteHostsManifestParser.parse(String(file.contentsToByteArray(), Charsets.UTF_8))
                if (manifest.problems.isNotEmpty()) {
                    message = "Fix ${manifest.problems.size} manifest ${if (manifest.problems.size == 1) "problem" else "problems"} before scanning"
                    return
                }
                if (manifest.entries.isEmpty()) {
                    message = "No hosts are listed in $REMOTE_HOSTS_FILE"
                    return
                }
                indicator.isIndeterminate = true
                results = RemoteHostsScanner.scan(manifest.entries)
            }

            override fun onSuccess() {
                ApplicationManager.getApplication().invokeLater {
                    model.items = results
                    status.text = message ?: "${results.count { it.urgency < 9 }} attention · ${results.count { it.urgency == 9 }} healthy · scanned ${results.size} at ${LocalTime.now().format(DateTimeFormatter.ofPattern("HH:mm"))}"
                }
            }
        }.queue()
    }

    private companion object {
        fun column(name: String, value: (RemoteHostResult) -> String) = object : ColumnInfo<RemoteHostResult, String>(name) {
            override fun valueOf(item: RemoteHostResult): String = value(item)
            override fun getComparator(): Comparator<RemoteHostResult> = compareBy(value)
        }
    }
}

class ScanRemoteHostsAction : DumbAwareAction() {
    override fun actionPerformed(e: AnActionEvent) {
        val project = e.project ?: return
        ToolWindowManager.getInstance(project).getToolWindow(TOOL_WINDOW_ID)?.activate {
            RemoteHostsPanels.panel(project)?.scan()
        }
    }

    companion object { const val TOOL_WINDOW_ID = "Remote Hosts Radar" }
}

object RemoteHostsPanels {
    private val panels = java.util.WeakHashMap<Project, RemoteHostsPanel>()
    fun register(project: Project, panel: RemoteHostsPanel) { panels[project] = panel }
    fun panel(project: Project): RemoteHostsPanel? = panels[project]
}
