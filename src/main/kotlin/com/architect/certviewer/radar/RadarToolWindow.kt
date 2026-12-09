package com.architect.certviewer.radar

import com.architect.certviewer.settings.CertViewConfigurable
import com.intellij.icons.AllIcons
import com.intellij.openapi.actionSystem.ActionManager
import com.intellij.openapi.actionSystem.ActionUpdateThread
import com.intellij.openapi.actionSystem.AnActionEvent
import com.intellij.openapi.actionSystem.DefaultActionGroup
import com.intellij.openapi.application.ApplicationManager
import com.intellij.openapi.fileEditor.OpenFileDescriptor
import com.intellij.openapi.options.ShowSettingsUtil
import com.intellij.openapi.project.DumbAwareAction
import com.intellij.openapi.project.Project
import com.intellij.ui.DoubleClickListener
import com.intellij.ui.ScrollPaneFactory
import com.intellij.ui.components.JBLabel
import com.intellij.ui.table.TableView
import com.intellij.util.ui.ColumnInfo
import com.intellij.util.ui.JBUI
import com.intellij.util.ui.ListTableModel
import java.awt.BorderLayout
import java.awt.Component
import java.awt.event.KeyAdapter
import java.awt.event.KeyEvent
import java.awt.event.MouseEvent
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import javax.swing.JPanel
import javax.swing.JTable
import javax.swing.table.DefaultTableCellRenderer
import javax.swing.table.TableCellRenderer

class RadarPanel(private val project: Project) : JPanel(BorderLayout()), com.intellij.openapi.Disposable {
    private val model = ListTableModel<RadarFinding>(
        column("", { it.issue.kind.severity }, renderer = SeverityRenderer()),
        column("Finding", { it.issue.kind.title }),
        column("Certificate", { it.issue.certificate }),
        column("Details", { it.issue.message }),
        column("File", { it.path }),
    )
    private val table = TableView(model)
    private val status = JBLabel().apply { border = JBUI.Borders.empty(4, 8) }

    init {
        table.setShowGrid(false)
        table.emptyText.text = "No findings yet"
        table.columnModel.getColumn(0).apply {
            maxWidth = JBUI.scale(28)
            minWidth = JBUI.scale(28)
        }
        object : DoubleClickListener() {
            override fun onDoubleClick(event: MouseEvent): Boolean = openSelected()
        }.installOn(table)
        table.addKeyListener(object : KeyAdapter() {
            override fun keyPressed(e: KeyEvent) {
                if (e.keyCode == KeyEvent.VK_ENTER && openSelected()) e.consume()
            }
        })

        val actions = DefaultActionGroup(RescanAction(), RevocationAction(), SettingsAction())
        ActionManager.getInstance().getAction(FETCH_CHAIN_ACTION)?.let(actions::add)
        val toolbar = ActionManager.getInstance().createActionToolbar("CertificateRadar", actions, false)
        toolbar.targetComponent = this

        val center = JPanel(BorderLayout())
        center.add(status, BorderLayout.NORTH)
        center.add(ScrollPaneFactory.createScrollPane(table), BorderLayout.CENTER)
        add(toolbar.component, BorderLayout.WEST)
        add(center, BorderLayout.CENTER)

        project.messageBus.connect(this).subscribe(RadarListener.TOPIC, RadarListener { report ->
            ApplicationManager.getApplication().invokeLater({ show(report) }, project.disposed)
        })
        val radar = CertificateRadar.getInstance(project)
        radar.report?.let(::show) ?: run {
            status.text = "Scanning…"
            radar.scan()
        }
    }

    private fun show(report: RadarReport) {
        model.items = report.findings
        val time = DateTimeFormatter.ofPattern("HH:mm").withZone(ZoneId.systemDefault()).format(report.finishedAt)
        val notes = listOfNotNull(
            report.skippedLargeFiles.takeIf { it > 0 }?.let { "$it skipped (larger than 8 MB)" },
            "stopped at ${RadarScanner.MAX_FILES} files".takeIf { report.truncated },
        )
        status.text = "${report.findings.size} ${if (report.findings.size == 1) "finding" else "findings"} in ${report.scannedFiles} certificate files · scanned at $time" +
            notes.joinToString("") { " · $it" }
        table.emptyText.text = "No expired, expiring, weak or misordered certificates found"
    }

    private fun openSelected(): Boolean {
        val finding = table.selectedObject ?: return false
        OpenFileDescriptor(project, finding.file).navigate(true)
        return true
    }

    override fun dispose() = Unit

    private inner class RescanAction : DumbAwareAction("Rescan Project", "Scan the project for certificate problems again", AllIcons.Actions.Refresh) {
        override fun actionPerformed(e: AnActionEvent) {
            status.text = "Scanning…"
            CertificateRadar.getInstance(project).scan()
        }

        override fun update(e: AnActionEvent) {
            e.presentation.isEnabled = !CertificateRadar.getInstance(project).isRunning
        }

        override fun getActionUpdateThread() = ActionUpdateThread.BGT
    }

    private inner class SettingsAction : DumbAwareAction("Radar Settings…", "Expiry threshold and excluded paths", AllIcons.General.Settings) {
        override fun actionPerformed(e: AnActionEvent) {
            ShowSettingsUtil.getInstance().showSettingsDialog(project, CertViewConfigurable::class.java)
        }
    }

    private inner class RevocationAction : DumbAwareAction("Check Revocation", "Explicitly contact OCSP responders or download CRLs for workspace certificates", AllIcons.General.Web) {
        override fun actionPerformed(e: AnActionEvent) {
            status.text = "Checking revocation (network)…"
            CertificateRadar.getInstance(project).scan(checkRevocation = true)
        }

        override fun update(e: AnActionEvent) {
            e.presentation.isEnabled = !CertificateRadar.getInstance(project).isRunning
        }

        override fun getActionUpdateThread() = ActionUpdateThread.BGT
    }

    private class SeverityRenderer : DefaultTableCellRenderer() {
        override fun getTableCellRendererComponent(table: JTable, value: Any?, selected: Boolean, focused: Boolean, row: Int, column: Int): Component {
            super.getTableCellRendererComponent(table, "", selected, focused, row, column)
            icon = when (value as? RadarSeverity) {
                RadarSeverity.ERROR -> AllIcons.General.Error
                RadarSeverity.WARNING -> AllIcons.General.Warning
                else -> AllIcons.General.Information
            }
            return this
        }
    }

    private companion object {
        const val FETCH_CHAIN_ACTION = "com.architect.certviewer.tools.FetchChain"

        fun column(name: String, value: (RadarFinding) -> Any, renderer: TableCellRenderer? = null) = object : ColumnInfo<RadarFinding, Any>(name) {
            override fun valueOf(item: RadarFinding): Any = value(item)
            override fun getRenderer(item: RadarFinding?): TableCellRenderer? = renderer
            override fun getComparator(): Comparator<RadarFinding> = compareBy { value(it).toString() }
        }
    }
}
