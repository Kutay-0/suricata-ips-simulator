"""Kurallar sekmesi: aç/kapa, aksiyonu değiştir, kural ekle/sil."""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (QAbstractItemView, QComboBox, QHBoxLayout, QHeaderView, QLabel,
                               QPlainTextEdit, QPushButton, QTableWidget, QTableWidgetItem,
                               QVBoxLayout, QWidget)

from engine.rules import RuleError
from engine.simulator import Simulator

from .style import ACCENT, DECISION_COLORS, MONO, MUTED
from .widgets import card

ACTION_CHOICES = ["Varsayılan", "alert", "drop", "pass"]
EXAMPLE = ('alert tcp any any -> $HOME_NET 6667 (msg:"IRC portuna baglanti istegi"; '
           'flags:S; sid:9000002; rev:1;)')


class RulesTab(QWidget):
    rules_changed = Signal()

    def __init__(self, sim: Simulator, parent=None):
        super().__init__(parent)
        self.sim = sim
        self._loading = False

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(10)
        t = QLabel("Kurallar")
        t.setObjectName("title")
        root.addWidget(t)
        policy = sim.cfg.suricata["policies"][0]
        info = QLabel(
            f"Kurallar gerçek Suricata söz dizimiyle <code>rules/</code> klasöründen okunur. "
            f"<b>Policy</b> ({policy['name']}): "
            f"{', '.join(policy['rulesets'])} kategorilerinde {policy['match_action']} → "
            f"{policy['new_action']}. Elle ayar, policy'den önce gelir "
            f"(S6'da 2010937'yi böyle alert'e çektik).")
        info.setWordWrap(True)
        info.setTextFormat(Qt.RichText)
        root.addWidget(info)

        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels(
            ["Açık", "SID", "Kategori", "Mesaj", "Kuraldaki aksiyon", "Elle ayar",
             "Uygulanan", "Eşik"])
        self.table.verticalHeader().hide()
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setShowGrid(False)
        self.table.verticalHeader().setDefaultSectionSize(32)
        hh = self.table.horizontalHeader()
        for col in range(8):
            hh.setSectionResizeMode(col, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.Stretch)
        self.table.horizontalHeaderItem(5).setToolTip(
            "Kurallar sekmesinde kural bazında verilen aksiyon (OPNsense'teki gibi)")
        self.table.horizontalHeaderItem(6).setToolTip(
            "Policy ve elle ayardan sonra IPS modunda uygulanacak aksiyon")
        self.table.itemChanged.connect(self._item_changed)
        self.table.currentCellChanged.connect(lambda r, *_: self._show_raw(r))
        root.addWidget(self.table, 1)

        bottom = QHBoxLayout()
        bottom.setSpacing(12)

        raw_card = card()
        rl = QVBoxLayout(raw_card)
        rl.setContentsMargins(12, 10, 12, 10)
        lbl = QLabel("Seçili kuralın metni")
        lbl.setObjectName("sectionTitle")
        rl.addWidget(lbl)
        self.raw = QPlainTextEdit()
        self.raw.setReadOnly(True)
        self.raw.setFont(QFont(MONO, 9))
        rl.addWidget(self.raw)
        row = QHBoxLayout()
        self.btn_delete = QPushButton("Seçili kuralı sil")
        self.btn_delete.clicked.connect(self._delete)
        reset = QPushButton("Lab ayarlarına dön")
        reset.setToolTip("Kuralları dosyadan, elle ayarları config/lab.yaml'dan yeniden yükler")
        reset.clicked.connect(self._reset)
        row.addWidget(self.btn_delete)
        row.addStretch(1)
        row.addWidget(reset)
        rl.addLayout(row)
        bottom.addWidget(raw_card, 1)

        add_card = card()
        al = QVBoxLayout(add_card)
        al.setContentsMargins(12, 10, 12, 10)
        lbl = QLabel("Yeni kural ekle")
        lbl.setObjectName("sectionTitle")
        al.addWidget(lbl)
        self.new_rule = QPlainTextEdit()
        self.new_rule.setFont(QFont(MONO, 9))
        self.new_rule.setPlaceholderText("Örnek:\n" + EXAMPLE)
        al.addWidget(self.new_rule)
        self.error = QLabel("")
        self.error.setWordWrap(True)
        self.error.setStyleSheet(f"color: {DECISION_COLORS['Düştü'][1]};")
        al.addWidget(self.error)
        row = QHBoxLayout()
        example = QPushButton("Örneği yaz")
        example.clicked.connect(lambda: self.new_rule.setPlainText(EXAMPLE))
        add = QPushButton("Kuralı ekle")
        add.setObjectName("primary")
        add.clicked.connect(self._add)
        row.addWidget(example)
        row.addStretch(1)
        row.addWidget(add)
        al.addLayout(row)
        bottom.addWidget(add_card, 1)
        root.addLayout(bottom)

        foot = QLabel("Değişiklikler hemen geçerli olur ve Simülatör sekmesindeki son gönderim "
                      "yeniden çalıştırılır. Uygulama kapanınca lab ayarlarına dönülür. "
                      "Lab senaryoları her zaman lab ayarlarıyla çalışır.")
        foot.setObjectName("muted")
        foot.setWordWrap(True)
        root.addWidget(foot)
        self.reload()

    # ------------------------------------------------------------

    def reload(self) -> None:
        self._loading = True
        rules = self.sim.rules.rules
        self.table.setRowCount(len(rules))
        for row, rule in enumerate(rules):
            on = QTableWidgetItem()
            on.setFlags(Qt.ItemIsUserCheckable | Qt.ItemIsEnabled | Qt.ItemIsSelectable)
            on.setCheckState(Qt.Checked if rule.enabled else Qt.Unchecked)
            on.setData(Qt.UserRole, rule.sid)
            self.table.setItem(row, 0, on)
            self.table.setItem(row, 1, QTableWidgetItem(str(rule.sid)))
            self.table.setItem(row, 2, QTableWidgetItem(rule.ruleset))
            msg = QTableWidgetItem(rule.msg)
            if not rule.enabled:
                msg.setForeground(QColor(MUTED))
            self.table.setItem(row, 3, msg)
            self.table.setItem(row, 4, QTableWidgetItem(rule.action))
            combo = QComboBox()
            combo.addItems(ACTION_CHOICES)
            current = self.sim.engine.overrides.get(rule.sid)
            combo.setCurrentText(current if current else "Varsayılan")
            combo.currentTextChanged.connect(lambda text, sid=rule.sid: self._override(sid, text))
            self.table.setCellWidget(row, 5, combo)
            self.table.setItem(row, 6, self._effective_item(rule))
            th = rule.threshold
            self.table.setItem(row, 7, QTableWidgetItem(
                f"{th['type']}: {th['count']} / {th['seconds']} sn" if th else "–"))
        self._loading = False
        self._show_raw(self.table.currentRow() if self.table.currentRow() >= 0 else 0)

    def _effective_item(self, rule) -> QTableWidgetItem:
        action = self.sim.engine.effective_action(rule) if rule.enabled else "kapalı"
        item = QTableWidgetItem(action)
        key = {"drop": "Düştü", "alert": "Uyarı", "pass": "Geçti"}.get(action)
        if key:
            item.setForeground(QColor(DECISION_COLORS[key][1]))
            f = item.font()
            f.setBold(True)
            item.setFont(f)
        else:
            item.setForeground(QColor(MUTED))
        return item

    def _rule_at(self, row: int):
        item = self.table.item(row, 0)
        return self.sim.rules.get(item.data(Qt.UserRole)) if item else None

    def _show_raw(self, row: int) -> None:
        rule = self._rule_at(row) if row >= 0 else None
        if rule is None:
            self.raw.clear()
            return
        text = rule.to_text()
        if rule.unsupported:
            text += f"\n\n# Desteklenmeyen anahtar kelimeler: {', '.join(rule.unsupported)}"
        self.raw.setPlainText(text)
        self.btn_delete.setEnabled(rule.ruleset == "local")
        self.btn_delete.setToolTip("" if rule.ruleset == "local" else
                                   "ET Open kuralları silinmez; kapatabilirsiniz")

    def _item_changed(self, item: QTableWidgetItem) -> None:
        if self._loading or item.column() != 0:
            return
        self.sim.rules.set_enabled(item.data(Qt.UserRole), item.checkState() == Qt.Checked)
        self._refresh_row(item.row())
        self.rules_changed.emit()

    def _override(self, sid: int, text: str) -> None:
        if self._loading:
            return
        self.sim.engine.set_override(sid, None if text == "Varsayılan" else text)
        row = next(r for r in range(self.table.rowCount())
                   if self.table.item(r, 0).data(Qt.UserRole) == sid)
        self._refresh_row(row)
        self.rules_changed.emit()

    def _refresh_row(self, row: int) -> None:
        rule = self._rule_at(row)
        self._loading = True
        self.table.setItem(row, 6, self._effective_item(rule))
        self.table.item(row, 3).setForeground(QColor("#222" if rule.enabled else MUTED))
        self._loading = False
        self._show_raw(row)

    def _add(self) -> None:
        text = " ".join(self.new_rule.toPlainText().split())
        if not text:
            self.error.setText("Önce bir kural yazın.")
            return
        try:
            rule = self.sim.rules.add(text, "local")
        except (RuleError, ValueError) as exc:
            self.error.setStyleSheet(f"color: {DECISION_COLORS['Düştü'][1]};")
            self.error.setText(f"Kural eklenemedi: {exc}")
            return
        self.error.setText("")
        self.new_rule.clear()
        self.reload()
        self.table.selectRow(self.table.rowCount() - 1)
        self.error.setStyleSheet(f"color: {ACCENT};")
        self.error.setText(f"sid {rule.sid} eklendi (local).")
        self.rules_changed.emit()

    def _delete(self) -> None:
        rule = self._rule_at(self.table.currentRow())
        if rule is None or rule.ruleset != "local":
            return
        self.sim.rules.remove(rule.sid)
        self.sim.engine.set_override(rule.sid, None)
        self.reload()
        self.rules_changed.emit()

    def _reset(self) -> None:
        self.sim.reload_rules()
        self.error.setText("")
        self.reload()
        self.rules_changed.emit()
