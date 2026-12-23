"""Simülatör sekmesi: mod seçimi, trafik listeleri, paket tablosu ve metrikler."""
from __future__ import annotations

import html
import json

from PySide6.QtCore import QSortFilterProxyModel, Qt, Signal
from PySide6.QtGui import QColor, QFont
from PySide6.QtWidgets import (QAbstractItemView, QButtonGroup, QComboBox, QFileDialog,
                               QGridLayout, QHBoxLayout, QHeaderView, QLabel,
                               QPlainTextEdit, QPushButton, QStackedWidget, QTableView,
                               QTabWidget, QTextBrowser, QTreeWidget, QTreeWidgetItem,
                               QVBoxLayout, QWidget, QApplication)

from engine.simulator import MODE_NAMES, RunResult, Simulator
from engine.traffic import CATALOG, GROUPS, by_group

from .style import ACCENT, DECISION_COLORS, MONO, MUTED
from .widgets import (DecisionBar, DecisionDelegate, MetricCard, PacketTableModel,
                      TopologyStrip, card, flag_text)

MODE_TIPS = {
    "off": "Suricata çalışmıyor. Trafik hiç incelenmeden hedefe gider.",
    "ids": "Suricata trafiğin bir kopyasını izler. Şüpheli paketi kaydeder ama durdurmaz.",
    "ips": "Trafik Suricata'nın içinden geçer. drop kuralına takılan paket hedefe ulaşmaz.",
}
CATEGORY_TIPS = {
    "port_tarama": "Saldırganın hedefte hangi servislerin açık olduğunu keşfetmesi (nmap).",
    "sqli": "DVWA'daki arama kutusuna veritabanı sorgusunu bozan girdiler göndermek.",
    "guvenli": "Normal kullanıcı trafiği. Hiçbir kurala takılmaması beklenir.",
    "karisik": "Saldırı ve normal trafiği aynı anda gönderir; gerçek ağa en yakın durum.",
}
FILTERS = [("Tüm paketler", None), ("Sadece uyarı ve düşenler", {"Uyarı", "Düştü"}),
           ("Geçti", {"Geçti"}), ("Uyarı", {"Uyarı"}), ("Düştü", {"Düştü"})]


def tr_num(x: float, digits: int = 2) -> str:
    return f"{x:,.{digits}f}".replace(",", "X").replace(".", ",").replace("X", ".")


def fmt_duration(sec: float) -> str:
    if sec < 60:
        return f"{tr_num(sec)} sn"
    if sec < 3600:
        return f"{int(sec // 60)} dk {int(sec % 60)} sn"
    return f"{int(sec // 3600)} sa {int(sec % 3600 // 60)} dk"


class DecisionFilter(QSortFilterProxyModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.allowed: set | None = None
        self.setSortRole(Qt.UserRole)

    def set_allowed(self, allowed) -> None:
        self.allowed = allowed
        self.invalidateFilter()

    def filterAcceptsRow(self, row, parent):
        if self.allowed is None:
            return True
        return self.sourceModel().records[row].decision in self.allowed


class SimulatorTab(QWidget):
    run_finished = Signal(object)

    def __init__(self, sim: Simulator, parent=None):
        super().__init__(parent)
        self.sim = sim
        self.mode = "ips"
        self.group = None
        self.last_selection: list[str] = []
        self.result: RunResult | None = None

        root = QVBoxLayout(self)
        root.setContentsMargins(16, 10, 16, 14)
        root.setSpacing(10)
        root.addLayout(self._header())

        topo_card = card()
        tl = QVBoxLayout(topo_card)
        tl.setContentsMargins(14, 10, 14, 6)
        self.topology = TopologyStrip(sim.cfg)
        tl.addWidget(self.topology)
        root.addWidget(topo_card)

        body = QHBoxLayout()
        body.setSpacing(12)
        body.addWidget(self._left_panel(), 0)
        body.addWidget(self._center_panel(), 1)
        body.addWidget(self._right_panel(), 0)
        root.addLayout(body, 1)

        self._set_mode("ips")
        self._select_group("port_tarama")

    # ------------------------------------------------------------ üst kısım

    def _header(self):
        row = QHBoxLayout()
        titles = QVBoxLayout()
        titles.setSpacing(0)
        t = QLabel("Suricata IPS Simülatörü")
        t.setObjectName("title")
        s = QLabel("OPNsense + Suricata lab ortamının simülasyonu · kurallar ve ölçümler gerçek lab'dan")
        s.setObjectName("subtitle")
        titles.addWidget(t)
        titles.addWidget(s)
        row.addLayout(titles)
        row.addStretch(1)
        lbl = QLabel("Suricata modu")
        lbl.setObjectName("muted")
        row.addWidget(lbl)
        self.mode_buttons = QButtonGroup(self)
        seg = QHBoxLayout()
        seg.setSpacing(0)
        for i, mode in enumerate(("off", "ids", "ips")):
            b = QPushButton(MODE_NAMES[mode])
            b.setCheckable(True)
            b.setObjectName("segmentLeft" if i == 0 else "segmentRight" if i == 2 else "segment")
            b.setToolTip(MODE_TIPS[mode])
            b.setCursor(Qt.PointingHandCursor)
            b.clicked.connect(lambda _=False, m=mode: self._set_mode(m, rerun=True))
            self.mode_buttons.addButton(b)
            seg.addWidget(b)
            setattr(self, f"btn_{mode}", b)
        row.addLayout(seg)
        return row

    # ------------------------------------------------------------ sol panel

    def _left_panel(self):
        panel = QWidget()
        panel.setFixedWidth(300)
        lay = QVBoxLayout(panel)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        title = QLabel("1. Trafik türü seç")
        title.setObjectName("sectionTitle")
        lay.addWidget(title)

        grid = QGridLayout()
        grid.setSpacing(6)
        self.cat_group = QButtonGroup(self)
        cats = [("port_tarama", "Port taramaları"), ("sqli", "SQL Injection"),
                ("guvenli", "Other (güvenli)"), ("karisik", "Karışık")]
        for i, (key, text) in enumerate(cats):
            b = QPushButton(text)
            b.setObjectName("category")
            b.setCheckable(True)
            b.setToolTip(CATEGORY_TIPS[key])
            b.setCursor(Qt.PointingHandCursor)
            b.clicked.connect(lambda _=False, k=key: self._select_group(k))
            self.cat_group.addButton(b)
            grid.addWidget(b, i // 2, i % 2)
            setattr(self, f"cat_{key}", b)
        lay.addLayout(grid)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Tür", "Durum"])
        self.tree.setRootIsDecorated(False)
        self.tree.header().setStretchLastSection(False)
        self.tree.header().setSectionResizeMode(0, QHeaderView.Stretch)
        self.tree.header().setSectionResizeMode(1, QHeaderView.Fixed)
        self.tree.header().resizeSection(1, 92)
        self.tree.setIndentation(12)
        self.tree.itemChanged.connect(lambda *_: self._update_send())
        lay.addWidget(self.tree, 1)

        hint = QLabel("Ölçülmüş: lab'da denendi · Modellenmiş: lab'daki kurallar ve "
                      "davranışlarla hesaplandı")
        hint.setObjectName("muted")
        hint.setWordWrap(True)
        lay.addWidget(hint)

        row = QHBoxLayout()
        self.btn_all = QPushButton("Tümünü seç")
        self.btn_all.clicked.connect(self._toggle_all)
        row.addWidget(self.btn_all)
        self.btn_send = QPushButton("Gönder  ▶")
        self.btn_send.setObjectName("primary")
        self.btn_send.setCursor(Qt.PointingHandCursor)
        self.btn_send.clicked.connect(self.send)
        row.addWidget(self.btn_send, 1)
        lay.addLayout(row)
        return panel

    def _make_item(self, parent, tt):
        item = QTreeWidgetItem(parent, [tt.name, tt.status])
        item.setFlags(item.flags() | Qt.ItemIsUserCheckable)
        item.setCheckState(0, Qt.Unchecked)
        item.setData(0, Qt.UserRole, tt.id)
        tip = f"<b>{html.escape(tt.name)}</b><br>{html.escape(tt.command)}<br><br>{html.escape(tt.description)}"
        item.setToolTip(0, tip)
        item.setToolTip(1, "Lab'da gerçekten denendi" if tt.measured
                        else "Lab'da denenmedi; lab'daki kurallar ve davranışlarla hesaplandı")
        item.setForeground(1, QColor(ACCENT if tt.measured else MUTED))
        return item

    def _select_group(self, key: str) -> None:
        self.group = key
        getattr(self, f"cat_{key}").setChecked(True)
        self.tree.blockSignals(True)
        self.tree.clear()
        if key == "karisik":
            self.tree.setRootIsDecorated(True)
            for gkey, gname in GROUPS.items():
                g = QTreeWidgetItem(self.tree, [gname, ""])
                g.setFlags(g.flags() | Qt.ItemIsUserCheckable | Qt.ItemIsAutoTristate)
                g.setCheckState(0, Qt.Unchecked)
                f = g.font(0)
                f.setBold(True)
                g.setFont(0, f)
                for tt in by_group(gkey):
                    self._make_item(g, tt)
                g.setExpanded(True)
        else:
            self.tree.setRootIsDecorated(False)
            for tt in by_group(key):
                self._make_item(self.tree, tt)
        self.tree.blockSignals(False)
        self._update_send()

    def _type_items(self):
        out = []
        for i in range(self.tree.topLevelItemCount()):
            top = self.tree.topLevelItem(i)
            if top.childCount():
                out += [top.child(j) for j in range(top.childCount())]
            else:
                out.append(top)
        return out

    def selected_types(self) -> list[str]:
        return [it.data(0, Qt.UserRole) for it in self._type_items()
                if it.checkState(0) == Qt.Checked]

    def set_checked(self, type_ids) -> None:
        self.tree.blockSignals(True)
        for it in self._type_items():
            it.setCheckState(0, Qt.Checked if it.data(0, Qt.UserRole) in type_ids else Qt.Unchecked)
        self.tree.blockSignals(False)
        self._update_send()

    def _toggle_all(self) -> None:
        items = self._type_items()
        all_on = all(it.checkState(0) == Qt.Checked for it in items)
        self.set_checked(set() if all_on else {it.data(0, Qt.UserRole) for it in items})

    def _update_send(self) -> None:
        n = len(self.selected_types())
        self.btn_send.setEnabled(n > 0)
        self.btn_send.setText(f"Gönder ({n})  ▶" if n else "Tür seçin")
        items = self._type_items()
        self.btn_all.setText("Temizle" if items and n == len(items) else "Tümünü seç")

    # ------------------------------------------------------------ orta panel

    def _center_panel(self):
        panel = QWidget()
        lay = QVBoxLayout(panel)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        bar = QHBoxLayout()
        title = QLabel("2. Paketler ve Suricata'nın kararı")
        title.setObjectName("sectionTitle")
        bar.addWidget(title)
        self.run_label = QLabel("")
        self.run_label.setObjectName("muted")
        bar.addWidget(self.run_label)
        bar.addStretch(1)
        self.filter = QComboBox()
        for text, _ in FILTERS:
            self.filter.addItem(text)
        self.filter.currentIndexChanged.connect(self._apply_filter)
        bar.addWidget(self.filter)
        lay.addLayout(bar)

        self.model = PacketTableModel(self)
        self.proxy = DecisionFilter(self)
        self.proxy.setSourceModel(self.model)
        self.table = QTableView()
        self.table.setModel(self.proxy)
        self.table.setItemDelegateForColumn(6, DecisionDelegate(self.table))
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setSortingEnabled(True)
        self.table.sortByColumn(0, Qt.AscendingOrder)
        self.table.verticalHeader().hide()
        self.table.verticalHeader().setDefaultSectionSize(28)
        self.table.setShowGrid(False)
        self.table.setAlternatingRowColors(False)
        hh = self.table.horizontalHeader()
        widths = [52, 72, 140, 0, 78, 76, 84, 80]
        for col, width in enumerate(widths):
            if width:
                hh.setSectionResizeMode(col, QHeaderView.Interactive)
                hh.resizeSection(col, width)
        hh.setSectionResizeMode(3, QHeaderView.Stretch)
        self.table.selectionModel().currentRowChanged.connect(self._row_changed)

        self.empty = QLabel("Soldan bir ya da birkaç trafik türü işaretleyip <b>Gönder</b>'e basın.<br>"
                            "Her paketin Suricata'dan nasıl geçtiği burada listelenir.")
        self.empty.setAlignment(Qt.AlignCenter)
        self.empty.setObjectName("muted")
        self.empty.setStyleSheet("background: white; border: 1px dashed #CFCFCF; border-radius: 8px;")
        self.stack = QStackedWidget()
        self.stack.addWidget(self.empty)
        self.stack.addWidget(self.table)
        lay.addWidget(self.stack, 3)

        self.bottom = QTabWidget()
        self.detail = QTextBrowser()
        self.outcomes = QTextBrowser()
        eve_box = QWidget()
        el = QVBoxLayout(eve_box)
        el.setContentsMargins(0, 6, 0, 0)
        self.eve = QPlainTextEdit()
        self.eve.setReadOnly(True)
        self.eve.setFont(QFont(MONO, 9))
        el.addWidget(self.eve)
        save = QPushButton("eve.json olarak kaydet…")
        save.clicked.connect(self._save_eve)
        el.addWidget(save, 0, Qt.AlignRight)
        self.bottom.addTab(self.detail, "Paket ayrıntısı")
        self.bottom.addTab(self.outcomes, "Saldırganın gördüğü")
        self.bottom.addTab(eve_box, "eve.json kayıtları")
        self.bottom.setMinimumHeight(210)
        lay.addWidget(self.bottom, 2)
        self.detail.setHtml(self._muted("Tablodan bir pakete tıklayın: neden geçtiği ya da "
                                        "düştüğü burada açıklanır."))
        return panel

    # ------------------------------------------------------------ sağ panel

    def _right_panel(self):
        panel = QWidget()
        panel.setFixedWidth(232)
        lay = QVBoxLayout(panel)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(8)
        title = QLabel("3. Sonuçlar")
        title.setObjectName("sectionTitle")
        lay.addWidget(title)
        self.m_packets = MetricCard("Gönderilen paket")
        self.m_latency = MetricCard("Ortalama gecikme",
                                    "Cevap alan paketlerin gidiş-dönüş süresi. Değerler lab'daki "
                                    "ping ölçümlerinden (50 paket) üretilir.")
        self.m_duration = MetricCard("Süre", "Simülasyondaki zaman (gerçekte beklenmez).")
        self.m_detect = MetricCard("Algılama oranı",
                                   "Seçilen saldırı türlerinden en az bir uyarı ya da "
                                   "engelleme üretenlerin oranı.")
        self.m_block = MetricCard("Engelleme oranı",
                                  "Seçilen saldırı türlerinden en az bir paketi düşürülenlerin oranı.")
        self.m_fp = MetricCard("Yanlış pozitif",
                               "Güvenli trafikten uyarı alan ya da düşürülen paket sayısı.")
        for m in (self.m_packets, self.m_latency, self.m_duration, self.m_detect,
                  self.m_block, self.m_fp):
            lay.addWidget(m)
        self.bar = DecisionBar()
        lay.addWidget(self.bar)
        lay.addStretch(1)
        return panel

    # ------------------------------------------------------------ çalıştırma

    def _set_mode(self, mode: str, rerun: bool = False) -> None:
        self.mode = mode
        getattr(self, f"btn_{mode}").setChecked(True)
        self.topology.set_mode(mode)
        if rerun and self.last_selection:
            self._run(self.last_selection)

    def send(self) -> None:
        types = self.selected_types()
        if types:
            self._run(types)

    def rerun_if_possible(self) -> None:
        if self.last_selection:
            self._run(self.last_selection)

    def _run(self, types: list[str]) -> None:
        QApplication.setOverrideCursor(Qt.WaitCursor)
        try:
            result = self.sim.run(types, self.mode)
        finally:
            QApplication.restoreOverrideCursor()
        self.last_selection = list(types)
        self.show_result(result)

    def show_result(self, result: RunResult, caption: str = "") -> None:
        self.result = result
        if result.mode != self.mode:
            self.mode = result.mode
            getattr(self, f"btn_{result.mode}").setChecked(True)
            self.topology.set_mode(result.mode)
        self.model.set_records(result.records)
        self.stack.setCurrentIndex(1)
        n = len(result.type_ids)
        self.run_label.setText(caption or f"· {MODE_NAMES[result.mode]} modunda {n} tür")
        self._apply_filter()
        self._show_metrics(result)
        self._show_outcomes(result)
        self.eve.setPlainText("\n".join(json.dumps(e, ensure_ascii=False) for e in result.events)
                              or "Bu çalıştırmada log kaydı oluşmadı.")
        self.topology.show_packet(None)
        self.detail.setHtml(self._muted("Tablodan bir pakete tıklayın: neden geçtiği ya da "
                                        "düştüğü burada açıklanır."))
        flagged = [i for i, r in enumerate(result.records) if r.decision != "Geçti"]
        self.table.selectRow(self.proxy.mapFromSource(
            self.model.index(flagged[0] if flagged else 0, 0)).row())
        self.run_finished.emit(result)

    def _apply_filter(self) -> None:
        self.proxy.set_allowed(FILTERS[self.filter.currentIndex()][1])

    def _show_metrics(self, r: RunResult) -> None:
        m = r.metrics
        self.m_packets.set(tr_num(m["gonderilen"], 0), f"{m['log']} log kaydı (eve.json)")
        base = self.sim.cfg.measurements["ping_ms"]["off"]["mean"]
        if m["ort_gecikme_ms"] is None:
            self.m_latency.set("–", "Hiçbir pakete cevap gelmedi")
        else:
            diff = m["ort_gecikme_ms"] - base
            self.m_latency.set(f"{tr_num(m['ort_gecikme_ms'])} ms",
                               "Suricata kapalıyken ~2,44 ms" if r.mode == "off"
                               else f"Kapalı moda göre {'+' if diff >= 0 else ''}{tr_num(diff)} ms")
        self.m_duration.set(fmt_duration(m["sure_s"]), "simülasyon zamanı")
        if m["saldiri"]:
            self.m_detect.set(f"%{m['algilama_orani']:g}".replace(".", ","),
                              f"{m['algilanan']}/{m['saldiri']} saldırı türü fark edildi")
            self.m_block.set(f"%{m['engelleme_orani']:g}".replace(".", ","),
                             f"{m['engellenen']}/{m['saldiri']} saldırı türü engellendi")
        else:
            self.m_detect.set("–", "Saldırı seçilmedi")
            self.m_block.set("–", "Saldırı seçilmedi")
        self.m_fp.set(str(m["yanlis_pozitif"]), "güvenli pakette uyarı/düşme")
        self.bar.set_counts({"Geçti": m["gecti"], "Uyarı": m["uyari"], "Düştü": m["dustu"]})

    def _show_outcomes(self, r: RunResult) -> None:
        parts = []
        for tid in r.type_ids:
            o = r.outcomes.get(tid)
            if o is None:
                continue
            tt = CATALOG[tid]
            mark = ""
            if o.attacker_success is not None and tt.group in ("port_tarama", "sqli"):
                mark = (" <span style='color:#791F1F'>· saldırgan amacına ulaştı</span>"
                        if o.attacker_success else
                        " <span style='color:#27500A'>· saldırgan amacına ulaşamadı</span>")
            parts.append(f"<p style='margin:6px 0 2px'><b>{html.escape(o.title)}</b> "
                         f"<span style='color:{MUTED}'>({html.escape(tt.command)})</span>{mark}<br>"
                         f"{html.escape(o.summary)}</p>")
            if o.details:
                lines = html.escape("\n".join(o.details[:40]))
                more = f"\n… {len(o.details) - 40} satır daha" if len(o.details) > 40 else ""
                parts.append(f"<pre style='font-family:{MONO}; font-size:9pt; margin:2px 0 8px'>"
                             f"{lines}{more}</pre>")
        self.outcomes.setHtml("".join(parts))

    # ------------------------------------------------------------ satır ayrıntısı

    @staticmethod
    def _muted(text: str) -> str:
        return f"<p style='color:{MUTED}'>{text}</p>"

    def _row_changed(self, current, _previous) -> None:
        if not current.isValid():
            return
        r = self.proxy.data(current, Qt.UserRole + 1)
        if r is None:
            return
        self.topology.show_packet(r.decision if self.mode != "off" else "Geçti",
                                  f"#{r.no} · {r.label}")
        self.detail.setHtml(self._record_html(r))

    def _record_html(self, r) -> str:
        bg, fg = DECISION_COLORS[r.decision]
        if self.result and self.result.mode == "off":
            what = "Suricata kapalı olduğu için paket incelenmeden hedefe gitti."
        elif r.decision == "Düştü":
            what = "IPS paketi hedefe ulaşmadan durdurdu. Saldırgan cevap alamadı."
        elif r.decision == "Uyarı":
            what = ("Suricata paketi şüpheli buldu ve kaydetti ama durdurmadı "
                    "(IDS pasif çalışır ya da kuralın aksiyonu alert).")
        else:
            what = "Paket hedefe ulaştı."
        proto = r.proto.upper()
        if r.proto == "tcp":
            proto += f" · {flag_text(r.flags)}"
        rows = [
            ("Paket", html.escape(r.label)),
            ("Yol", f"{r.src}:{r.sport} → OPNsense (em1 → em2) → {r.dst}:{r.dport}"
                    if r.proto != "icmp" else f"{r.src} → OPNsense → {r.dst}"),
            ("Protokol", proto),
            ("Suricata", html.escape(r.note)),
        ]
        for info in r.rules_info:
            th = info["threshold"]
            th_txt = (f" · eşik: {th['type']}, {th['seconds']} sn içinde {th['count']} eşleşme"
                      if th else "")
            rows.append((f"Kural {info['sid']}", f"{html.escape(info['msg'])}<br>"
                         f"<span style='color:{MUTED}'>kategori: {info['ruleset']} · "
                         f"uygulanan aksiyon: {info['action']}{th_txt}</span>"))
        rows.append(("Hedefin cevabı", html.escape(r.response)))
        rows.append(("Gecikme", "–" if r.latency_ms is None
                     else f"{r.latency_ms:.3f} ms".replace(".", ",")))
        body = "".join(f"<tr><td style='color:{MUTED}; padding:2px 14px 2px 0; vertical-align:top'>"
                       f"{k}</td><td style='padding:2px 0'>{v}</td></tr>" for k, v in rows)
        return (f"<p style='margin:4px 0 8px'><span style='background:{bg}; color:{fg}; "
                f"padding:2px 8px'>&nbsp;{r.decision}&nbsp;</span>&nbsp; {html.escape(what)}</p>"
                f"<table>{body}</table>")

    def _save_eve(self) -> None:
        if not self.result or not self.result.events:
            return
        path, _ = QFileDialog.getSaveFileName(self, "eve.json kaydet", "eve.json",
                                              "JSON satırları (*.json)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                for e in self.result.events:
                    f.write(json.dumps(e, ensure_ascii=False) + "\n")
