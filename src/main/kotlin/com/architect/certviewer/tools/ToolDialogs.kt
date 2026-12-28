package com.architect.certviewer.tools

import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.ComboBox
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.openapi.ui.ValidationInfo
import com.intellij.openapi.vfs.VirtualFile
import com.intellij.ui.JBColor
import com.intellij.ui.ScrollPaneFactory
import com.intellij.ui.components.JBPasswordField
import com.intellij.ui.components.JBTextField
import com.intellij.ui.table.JBTable
import com.intellij.util.ui.FormBuilder
import com.intellij.util.ui.JBUI
import java.awt.Component
import java.awt.Font
import javax.swing.JComponent
import javax.swing.JSpinner
import javax.swing.JTable
import javax.swing.SpinnerNumberModel
import javax.swing.table.AbstractTableModel
import javax.swing.table.DefaultTableCellRenderer

class GenerateRequest(
    val commonName: String,
    val dnsNames: List<String>,
    val validityDays: Int,
    val key: KeyChoice,
    val baseName: String,
    val alias: String,
    val password: CharArray,
)

class GenerateCertificateDialog(project: Project, private val directory: VirtualFile) : DialogWrapper(project, true) {
    private val commonName = JBTextField("localhost")
    private val dnsNames = JBTextField("localhost")
    private val validity = JSpinner(SpinnerNumberModel(365, 1, 3650, 1))
    private val keyChoice = ComboBox(KeyChoice.entries.toTypedArray())
    private val fileName = JBTextField("localhost")
    private val password = JBPasswordField()
    private val confirm = JBPasswordField()
    private var captured = CharArray(0)

    init {
        title = "Generate Self-Signed Certificate"
        init()
    }

    override fun createCenterPanel(): JComponent = FormBuilder.createFormBuilder()
        .addLabeledComponent("Common name (CN):", commonName)
        .addLabeledComponent("DNS names and IPs:", dnsNames)
        .addTooltip("Comma-separated, for example localhost, api.example.test, *.dev.example.test, 127.0.0.1, ::1")
        .addLabeledComponent("Valid for (days):", validity)
        .addLabeledComponent("Key:", keyChoice)
        .addLabeledComponent("File name:", fileName)
        .addTooltip("Writes <name>.p12 (key and certificate) and <name>.pem (certificate only) in ${directory.presentableUrl}")
        .addLabeledComponent("PKCS#12 password:", password)
        .addLabeledComponent("Confirm password:", confirm)
        .panel.apply { preferredSize = JBUI.size(520, preferredSize.height) }

    override fun getPreferredFocusedComponent(): JComponent = commonName

    override fun doValidate(): ValidationInfo? {
        if (commonName.text.isBlank()) return ValidationInfo("Enter a common name", commonName)
        val invalid = CertificateTools.dnsNames(dnsNames.text).firstOrNull { runCatching { SelfSignedCertificates.parseGeneralName(it) }.isFailure }
        if (invalid != null) return ValidationInfo("\"$invalid\" is not a valid DNS name or IP address", dnsNames)
        if (!FILE_NAME.matches(fileName.text.trim())) return ValidationInfo("Use letters, digits, dots, dashes and underscores", fileName)
        if (password.password.size < MIN_PASSWORD) return ValidationInfo("Use at least $MIN_PASSWORD characters: the PKCS#12 file holds the private key", password)
        if (!password.password.contentEquals(confirm.password)) return ValidationInfo("Passwords do not match", confirm)
        return null
    }

    // The fields are cleared on dispose, so capture the password first.
    override fun doOKAction() {
        captured = password.password
        super.doOKAction()
    }

    fun request() = GenerateRequest(
        commonName = commonName.text.trim(),
        dnsNames = CertificateTools.dnsNames(dnsNames.text),
        validityDays = validity.value as Int,
        key = keyChoice.item,
        baseName = fileName.text.trim(),
        alias = fileName.text.trim(),
        password = captured,
    )

    override fun dispose() {
        password.text = ""
        confirm.text = ""
        super.dispose()
    }

    private companion object {
        const val MIN_PASSWORD = 6
        val FILE_NAME = Regex("^[A-Za-z0-9._-]{1,100}$")
    }
}

class CompareCertificatesDialog(project: Project, private val firstName: String, private val secondName: String, private val rows: List<CertificateTools.ComparisonRow>) :
    DialogWrapper(project, false) {
    init {
        val changed = rows.count { it.differs }
        title = "Compare Certificates: ${if (changed == 0) "identical fields" else "$changed ${if (changed == 1) "field differs" else "fields differ"}"}"
        init()
    }

    override fun createCenterPanel(): JComponent {
        val model = object : AbstractTableModel() {
            override fun getRowCount() = rows.size
            override fun getColumnCount() = 3
            override fun getColumnName(column: Int) = listOf("Field", firstName, secondName)[column]
            override fun getValueAt(row: Int, column: Int): String = rows[row].let { listOf(it.field, it.first, it.second)[column] }
        }
        val table = JBTable(model)
        table.setDefaultRenderer(Any::class.java, object : DefaultTableCellRenderer() {
            override fun getTableCellRendererComponent(table: JTable, value: Any?, selected: Boolean, focused: Boolean, row: Int, column: Int): Component {
                super.getTableCellRendererComponent(table, value, selected, focused, row, column)
                val differs = rows[row].differs
                font = if (differs) font.deriveFont(Font.BOLD) else font.deriveFont(Font.PLAIN)
                if (!selected) foreground = if (differs && column > 0) JBColor.namedColor("Label.errorForeground", JBColor.RED) else table.foreground
                toolTipText = value?.toString()
                return this
            }
        })
        table.columnModel.getColumn(0).preferredWidth = JBUI.scale(140)
        return ScrollPaneFactory.createScrollPane(table).apply { preferredSize = JBUI.size(900, 420) }
    }

    override fun createActions() = arrayOf(okAction)
}
