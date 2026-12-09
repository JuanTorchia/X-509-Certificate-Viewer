package com.architect.certviewer.ui

import com.intellij.openapi.project.Project
import com.intellij.openapi.ui.DialogWrapper
import com.intellij.ui.components.JBList
import com.intellij.ui.components.JBScrollPane
import com.intellij.util.ui.JBUI
import javax.swing.JComponent

fun chooseValue(project: Project, title: String, values: List<String>): String? {
    if (values.isEmpty()) return null
    val dialog = ChoiceDialog(project, title, values)
    return dialog.takeIf { it.showAndGet() }?.selectedValue
}

private class ChoiceDialog(project: Project, dialogTitle: String, private val values: List<String>) : DialogWrapper(project, true) {
    private val choices = JBList(values).apply { selectedIndex = 0 }
    val selectedValue: String? get() = choices.selectedValue

    init {
        title = dialogTitle
        init()
    }

    override fun createCenterPanel(): JComponent = JBScrollPane(choices).apply {
        preferredSize = JBUI.size(480, (values.size * 24 + 12).coerceIn(96, 320))
    }

    override fun getPreferredFocusedComponent(): JComponent = choices
}
