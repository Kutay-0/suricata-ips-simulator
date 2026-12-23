"""Lab senaryoları sekmesi: S1-S7 ve gecikme ölçümü, lab sonucuyla yan yana."""
from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QHBoxLayout, QHeaderView,
                               QLabel, QListWidget, QListWidgetItem, QPushButton,
                               QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)

from engine.scenarios import SCENARIOS, ScenarioResult

from .style import DECISION_COLORS, MUTED
from .widgets import card


class ScenariosTab(QWidget):
    open_run = Signal(object, str)          # RunResult, açıklama

    def __init__(self, parent=None):
        super().__init__(parent)
        self.results: dict[str, ScenarioResult] = {}

        root = QHBoxLayout(self)
        root.setContentsMargins(16, 14, 16, 14)
        root.setSpacing(14)

        left = QVBoxLayout()
        t = QLabel("Lab senaryoları")
        t.setObjectName("title")
        left.addWidget(t)
        s = QLabel("Sanal makinelerde yaptığımız testler, aynı ayarlarla simülatörde "
                   "tekrar çalıştırılır ve sonuçlar yan yana konur.")
        s.setObjectName("subtitle")
        s.setWordWrap(True)
        left.addWidget(s)
        self.list = QListWidget()
        self.list.setFixedWidth(330)
        for sc in SCENARIOS:
            item = QListWidgetItem(f"{sc.id}   {sc.title}")
            item.setData(Qt.UserRole, sc.id)
            self.list.addItem(item)
        self.list.currentRowChanged.connect(self._show)
        left.addWidget(self.list, 1)
        row = QHBoxLayout()
        self.btn_run = QPushButton("Seçiliyi çalıştır")
        self.btn_run.clicked.connect(self.run_selected)
        self.btn_all = QPushButton("Tümünü çalıştır")
        self.btn_all.setObjectName("primary")
        self.btn_all.clicked.connect(self.run_all)
        row.addWidget(self.btn_run)
        row.addWidget(self.btn_all, 1)
        left.addLayout(row)
        self.summary = QLabel("")
        self.summary.setObjectName("muted")
        left.addWidget(self.summary)
        root.addLayout(left)

        detail = card()
        dl = QVBoxLayout(detail)
        dl.setContentsMargins(18, 16, 18, 16)
        dl.setSpacing(8)
        self.d_title = QLabel()
        self.d_title.setObjectName("title")
        self.d_setup = QLabel()
        self.d_setup.setWordWrap(True)
        self.d_question = QLabel()
        self.d_question.setObjectName("muted")
        self.d_question.setWordWrap(True)
        for w in (self.d_title, self.d_setup, self.d_question):
            dl.addWidget(w)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Ölçüt", "Lab'da", "Simülasyonda", ""])
        self.table.verticalHeader().hide()
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionMode(QAbstractItemView.NoSelection)
        self.table.setShowGrid(False)
        self.table.verticalHeader().setDefaultSectionSize(30)
        hh = self.table.horizontalHeader()
        hh.setSectionResizeMode(0, QHeaderView.Stretch)
        hh.setSectionResizeMode(1, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(2, QHeaderView.ResizeToContents)
        hh.setSectionResizeMode(3, QHeaderView.Fixed)
        hh.resizeSection(3, 90)
        dl.addWidget(self.table, 1)

        self.d_note = QLabel()
        self.d_note.setObjectName("note")
        self.d_note.setWordWrap(True)
        dl.addWidget(self.d_note)
        self.run_buttons = QHBoxLayout()
        dl.addLayout(self.run_buttons)
        root.addWidget(detail, 1)

        self.list.setCurrentRow(0)

    # ------------------------------------------------------------

    def run_selected(self) -> None:
        sc = SCENARIOS[self.list.currentRow()]
        self._run([sc])

    def run_all(self) -> None:
        self._run(SCENARIOS)

    def _run(self, scenarios) -> None:
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            for sc in scenarios:
                self.results[sc.id] = sc.run()
        finally:
            QApplication.restoreOverrideCursor()
        self._refresh_list()
        self._show(self.list.currentRow())

    def _refresh_list(self) -> None:
        ok_total = checks_total = 0
        for i, sc in enumerate(SCENARIOS):
            item = self.list.item(i)
            res = self.results.get(sc.id)
            if res is None:
                item.setText(f"{sc.id}   {sc.title}")
                continue
            ok = sum(c.ok for c in res.checks)
            ok_total += ok
            checks_total += len(res.checks)
            mark = "✓" if res.passed else "✗"
            item.setText(f"{sc.id}   {sc.title}    {mark} {res.score}")
            item.setForeground(QColor(DECISION_COLORS["Geçti"][1] if res.passed
                                      else DECISION_COLORS["Düştü"][1]))
        if checks_total:
            self.summary.setText(f"{len(self.results)} senaryo çalıştı · "
                                 f"{ok_total}/{checks_total} ölçüt lab ile uyuştu")

    def _show(self, row: int) -> None:
        if row < 0:
            return
        sc = SCENARIOS[row]
        self.d_title.setText(f"{sc.id} · {sc.title}")
        self.d_setup.setText(f"<b>Lab'da ne yaptık:</b> {sc.lab_setup}")
        self.d_question.setText(f"Soru: {sc.question}")
        notes = []
        if sc.calibrated:
            notes.append("Kalibre edildi: " + sc.note)
        elif sc.note:
            notes.append(sc.note)
        self.d_note.setText("\n".join(notes))
        self.d_note.setVisible(bool(notes))

        while self.run_buttons.count():
            w = self.run_buttons.takeAt(0).widget()
            if w:
                w.hide()
                w.setParent(None)
                w.deleteLater()

        res = self.results.get(sc.id)
        self.table.setRowCount(0)
        if res is None:
            self.table.setRowCount(1)
            msg = QTableWidgetItem("Henüz çalıştırılmadı. \"Seçiliyi çalıştır\"a basın.")
            msg.setForeground(QColor(MUTED))
            self.table.setItem(0, 0, msg)
            return
        self.table.setRowCount(len(res.checks))
        for i, c in enumerate(res.checks):
            self.table.setItem(i, 0, QTableWidgetItem(c.label))
            self.table.setItem(i, 1, QTableWidgetItem(c.lab))
            self.table.setItem(i, 2, QTableWidgetItem(c.sim))
            bg, fg = DECISION_COLORS["Geçti" if c.ok else "Düştü"]
            mark = QTableWidgetItem("Uyuşuyor" if c.ok else "Uyuşmuyor")
            mark.setForeground(QColor(fg))
            mark.setBackground(QColor(bg))
            mark.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(i, 3, mark)
        for label, run in res.runs.items():
            b = QPushButton(f"Paketleri göster: {label}")
            b.setToolTip("Bu çalıştırmanın paketlerini Simülatör sekmesinde açar")
            b.clicked.connect(lambda _=False, r=run, l=label, s=sc:
                              self.open_run.emit(r, f"· Senaryo {s.id} ({l})"))
            self.run_buttons.addWidget(b)
        self.run_buttons.addStretch(1)
