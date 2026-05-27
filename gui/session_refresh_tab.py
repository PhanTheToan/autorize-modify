#!/usr/bin/env python
# -*- coding: utf-8 -*-

import sys
sys.path.append("..")

from threading import Lock

from java.lang import Runnable
from java.awt import Color, Dimension
from java.awt.event import ActionListener
from javax.swing import (
    JCheckBox, JLabel, JTextField, JTextArea, JButton, JPanel,
    JScrollPane, JTable, JComboBox, GroupLayout, SwingUtilities
)
from javax.swing.table import DefaultTableModel
from javax.swing.border import LineBorder
from javax.swing import DefaultCellEditor

RULE_TYPES = ["Set-Cookie", "JSON Body", "Response Header"]

_STATUS_COLORS = {
    'info':    Color(80, 80, 80),
    'success': Color(0, 128, 0),
    'error':   Color.RED,
    'warning': Color(200, 120, 0),
}


class _UpdateStatusEDT(Runnable):
    def __init__(self, label, text, color):
        self._label = label
        self._text = text
        self._color = color

    def run(self):
        self._label.setText(self._text)
        self._label.setForeground(self._color)


class _UpdateHeadersEDT(Runnable):
    def __init__(self, text_area, text):
        self._text_area = text_area
        self._text = text

    def run(self):
        self._text_area.setText(self._text)


class SessionRefreshTab(object):
    """UI panel and state for dynamic session token refresh."""

    def __init__(self, extender):
        self._extender = extender
        self._refresh_lock = Lock()
        self._refresh_count = 0
        self.panel = None

    def draw(self):
        # -- Enable checkbox --
        self.enableCheckBox = JCheckBox("Enable Auto-Refresh Session")

        # -- Trigger condition --
        triggerLabel = JLabel("Expiry Trigger (status code or response regex):")
        self.triggerField = JTextField("401", 15)

        # -- Refresh request template --
        requestLabel = JLabel("Refresh Request Template (raw HTTP):")
        self.refreshRequestArea = JTextArea(8, 60)
        self.refreshRequestArea.setLineWrap(False)
        self.refreshRequestArea.setText(
            "POST /api/v1/auth/token/refresh HTTP/1.1\r\n"
            "Host: example.com\r\n"
            "Cookie: session_token=YOUR_REFRESH_TOKEN_HERE\r\n"
            "Content-Type: application/json\r\n"
            "\r\n"
            "{}"
        )
        scrollRequest = JScrollPane(self.refreshRequestArea)
        scrollRequest.setBorder(LineBorder(Color.BLACK))
        scrollRequest.setPreferredSize(Dimension(600, 160))

        # -- Extraction rules table --
        rulesLabel = JLabel("Token Extraction Rules:")

        col_names = ["Type", "Source Name / JSON Path", "Target Header Format (use {value})"]
        self.rulesModel = DefaultTableModel(col_names, 0)
        self.rulesTable = JTable(self.rulesModel)
        self.rulesTable.setRowHeight(24)
        self.rulesTable.putClientProperty("terminateEditOnFocusLost", True)

        type_combo = JComboBox(RULE_TYPES)
        self.rulesTable.getColumnModel().getColumn(0).setCellEditor(
            DefaultCellEditor(type_combo)
        )
        self.rulesTable.getColumnModel().getColumn(0).setPreferredWidth(110)
        self.rulesTable.getColumnModel().getColumn(1).setPreferredWidth(180)
        self.rulesTable.getColumnModel().getColumn(2).setPreferredWidth(290)

        scrollRules = JScrollPane(self.rulesTable)
        scrollRules.setBorder(LineBorder(Color.BLACK))
        scrollRules.setPreferredSize(Dimension(600, 120))

        addRuleBtn    = JButton("Add Rule",    actionPerformed=self._addRule)
        removeRuleBtn = JButton("Remove Rule", actionPerformed=self._removeRule)

        # -- Status line --
        statusLabel   = JLabel("Status:")
        self.statusField = JLabel("Idle")
        self.statusField.setForeground(_STATUS_COLORS['info'])

        # -- Layout --
        self.panel = JPanel()
        layout = GroupLayout(self.panel)
        self.panel.setLayout(layout)
        layout.setAutoCreateGaps(True)
        layout.setAutoCreateContainerGaps(True)

        PS = GroupLayout.PREFERRED_SIZE

        layout.setHorizontalGroup(
            layout.createParallelGroup()
                .addComponent(self.enableCheckBox)
                .addGroup(
                    layout.createSequentialGroup()
                        .addComponent(triggerLabel, PS, PS, PS)
                        .addComponent(self.triggerField, PS, 130, PS)
                )
                .addComponent(requestLabel, PS, PS, PS)
                .addComponent(scrollRequest, PS, 600, PS)
                .addComponent(rulesLabel, PS, PS, PS)
                .addComponent(scrollRules, PS, 600, PS)
                .addGroup(
                    layout.createSequentialGroup()
                        .addComponent(addRuleBtn,    PS, PS, PS)
                        .addComponent(removeRuleBtn, PS, PS, PS)
                )
                .addGroup(
                    layout.createSequentialGroup()
                        .addComponent(statusLabel,   PS, PS, PS)
                        .addComponent(self.statusField, PS, PS, PS)
                )
        )

        layout.setVerticalGroup(
            layout.createSequentialGroup()
                .addComponent(self.enableCheckBox, PS, PS, PS)
                .addGroup(
                    layout.createParallelGroup(GroupLayout.Alignment.BASELINE)
                        .addComponent(triggerLabel,     PS, PS, PS)
                        .addComponent(self.triggerField, PS, PS, PS)
                )
                .addComponent(requestLabel,  PS, PS, PS)
                .addComponent(scrollRequest, PS, PS, PS)
                .addComponent(rulesLabel,    PS, PS, PS)
                .addComponent(scrollRules,   PS, PS, PS)
                .addGroup(
                    layout.createParallelGroup(GroupLayout.Alignment.BASELINE)
                        .addComponent(addRuleBtn,    PS, PS, PS)
                        .addComponent(removeRuleBtn, PS, PS, PS)
                )
                .addGroup(
                    layout.createParallelGroup(GroupLayout.Alignment.BASELINE)
                        .addComponent(statusLabel,   PS, PS, PS)
                        .addComponent(self.statusField, PS, PS, PS)
                )
        )

    # ------------------------------------------------------------------ #
    # Button callbacks
    # ------------------------------------------------------------------ #
    def _addRule(self, event):
        self.rulesModel.addRow(["Set-Cookie", "", "Cookie: name={value}"])

    def _removeRule(self, event):
        selected = self.rulesTable.getSelectedRow()
        if selected >= 0:
            # Stop any active editor before removing the row
            if self.rulesTable.isEditing():
                self.rulesTable.getCellEditor().stopCellEditing()
            self.rulesModel.removeRow(selected)

    # ------------------------------------------------------------------ #
    # Public accessors used by authorization logic
    # ------------------------------------------------------------------ #
    def isRefreshEnabled(self):
        return self.enableCheckBox.isSelected()

    def getTriggerCondition(self):
        return self.triggerField.getText().strip()

    def getRefreshRequestText(self):
        return self.refreshRequestArea.getText()

    def getRules(self):
        """Return list of {type, source, target} dicts for all valid rows."""
        # Stop any active editor so the current cell value is committed
        if self.rulesTable.isEditing():
            self.rulesTable.getCellEditor().stopCellEditing()

        rules = []
        for i in range(self.rulesModel.getRowCount()):
            rule_type = self.rulesModel.getValueAt(i, 0)
            source    = self.rulesModel.getValueAt(i, 1)
            target    = self.rulesModel.getValueAt(i, 2)
            if rule_type and source and target:
                rules.append({
                    'type':   str(rule_type).strip(),
                    'source': str(source).strip(),
                    'target': str(target).strip(),
                })
        return rules

    def setStatus(self, text, status='info'):
        """Thread-safe status update. status: 'info'|'success'|'error'|'warning'."""
        color = _STATUS_COLORS.get(status, _STATUS_COLORS['info'])
        SwingUtilities.invokeLater(_UpdateStatusEDT(self.statusField, text, color))

    # ------------------------------------------------------------------ #
    # Utility for updating a JTextArea from a background thread
    # ------------------------------------------------------------------ #
    @staticmethod
    def updateTextArea(text_area, text):
        SwingUtilities.invokeLater(_UpdateHeadersEDT(text_area, text))
