"""Özel bileşenler: topoloji şeridi, karar çubuğu, metrik kartı, paket tablosu."""
from __future__ import annotations

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import (QFrame, QLabel, QSizePolicy, QStyle, QStyledItemDelegate,
                               QVBoxLayout, QWidget)

from .style import ACCENT, ACCENT_LIGHT, BORDER, DECISION_COLORS, MUTED


def card(parent=None) -> QFrame:
    frame = QFrame(parent)
    frame.setObjectName("card")
    return frame


# ---------------------------------------------------------------- topoloji

class TopologyStrip(QWidget):
    """Kali -> OPNsense/Suricata -> Metasploitable. Seçili paketin nerede durduğunu gösterir."""

    def __init__(self, cfg, parent=None):
        super().__init__(parent)
        self.cfg = cfg
        self.mode = "ips"
        self.decision: str | None = None
        self.caption = ""
        self.setMinimumHeight(104)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

    def set_mode(self, mode: str) -> None:
        self.mode = mode
        self.update()

    def show_packet(self, decision: str | None, caption: str = "") -> None:
        self.decision, self.caption = decision, caption
        self.update()

    def _box(self, p: QPainter, rect: QRectF, title: str, lines: list[str],
             fill: str, border: str, text: str) -> None:
        p.setPen(QPen(QColor(border), 1.2))
        p.setBrush(QColor(fill))
        p.drawRoundedRect(rect, 9, 9)
        p.setPen(QColor(text))
        f = QFont(self.font())
        f.setBold(True)
        p.setFont(f)
        p.drawText(rect.adjusted(12, 8, -8, 0), Qt.AlignLeft | Qt.AlignTop, title)
        f.setBold(False)
        f.setPointSizeF(self.font().pointSizeF() - 0.5)
        p.setFont(f)
        for i, line in enumerate(lines):
            p.setPen(QColor(MUTED if fill == "#FFFFFF" else text))
            p.drawText(rect.adjusted(12, 30 + i * 17, -8, 0), Qt.AlignLeft | Qt.AlignTop, line)

    def _arrow(self, p: QPainter, x1: float, x2: float, y: float, color: str,
               dashed=False, blocked=False) -> None:
        pen = QPen(QColor(color), 2)
        if dashed:
            pen.setStyle(Qt.DashLine)
        p.setPen(pen)
        p.drawLine(int(x1), int(y), int(x2 - 8), int(y))
        path = QPainterPath()
        path.moveTo(x2, y)
        path.lineTo(x2 - 9, y - 5)
        path.lineTo(x2 - 9, y + 5)
        path.closeSubpath()
        p.fillPath(path, QColor(color))
        if blocked:
            mid = (x1 + x2) / 2
            p.setPen(QPen(QColor(DECISION_COLORS["Düştü"][1]), 2.5))
            p.drawLine(int(mid - 7), int(y - 7), int(mid + 7), int(y + 7))
            p.drawLine(int(mid - 7), int(y + 7), int(mid + 7), int(y - 7))

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, h = self.width(), 76
        gap = 70
        bw = (w - 2 * gap - 2) / 3
        y = 8
        kali = QRectF(1, y, bw, h)
        sur = QRectF(bw + gap + 1, y, bw, h)
        tgt = QRectF(2 * (bw + gap) + 1, y, bw, h)
        ay = y + h / 2

        mode_lines = {"off": "Kapalı: trafik incelenmiyor",
                      "ids": "IDS: kopyayı izler, durdurmaz",
                      "ips": "IPS: inline, drop uygular"}
        d = self.decision
        if self.mode == "off":
            sfill, sborder, stext = "#F3F3F3", BORDER, MUTED
        elif d in DECISION_COLORS:
            bg, fg = DECISION_COLORS[d]
            sfill, sborder, stext = bg, fg, fg
        else:
            sfill, sborder, stext = ACCENT_LIGHT, ACCENT, ACCENT

        hosts = self.cfg.hosts
        self._box(p, kali, "Kali (saldırgan)", [f"{hosts['kali'].ip} · LAN"],
                  "#FFFFFF", BORDER, "#222")
        self._box(p, sur, "OPNsense + Suricata", ["em1 → em2", mode_lines[self.mode]],
                  sfill, sborder, stext)
        self._box(p, tgt, "Metasploitable2 + DVWA", [f"{hosts['metasploitable'].ip} · DMZ"],
                  "#FFFFFF", BORDER, "#222")

        active = d is not None
        self._arrow(p, kali.right() + 6, sur.left() - 4, ay,
                    ACCENT if active else "#B5B5B5", dashed=not active)
        dropped = d == "Düştü"
        color = (DECISION_COLORS["Düştü"][1] if dropped
                 else DECISION_COLORS["Geçti"][1] if active else "#B5B5B5")
        self._arrow(p, sur.right() + 6, tgt.left() - 4, ay, color,
                    dashed=not active or dropped, blocked=dropped)
        if self.caption:
            p.setPen(QColor(MUTED))
            p.drawText(QRectF(0, y + h + 4, w, 18), Qt.AlignHCenter, self.caption)
        p.end()


# ---------------------------------------------------------------- karar çubuğu

class DecisionBar(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.counts = {"Geçti": 0, "Uyarı": 0, "Düştü": 0}
        self.setFixedHeight(80)

    def set_counts(self, counts: dict) -> None:
        self.counts = counts
        self.update()

    def paintEvent(self, _):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        total = sum(self.counts.values())
        bar = QRectF(0, 4, self.width() - 1, 14)
        p.setPen(Qt.NoPen)
        p.setBrush(QColor("#EFEFEF"))
        p.drawRoundedRect(bar, 6, 6)
        if total:
            clip = QPainterPath()
            clip.addRoundedRect(bar, 6, 6)
            p.setClipPath(clip)
            x = bar.left()
            for key in ("Geçti", "Uyarı", "Düştü"):
                part = bar.width() * self.counts[key] / total
                if part > 0:
                    p.setBrush(QColor(DECISION_COLORS[key][1] if key != "Geçti" else "#97C459"))
                    p.drawRect(QRectF(x, bar.top(), max(part, 2), bar.height()))
                x += part
            p.setClipping(False)
        for i, key in enumerate(("Geçti", "Uyarı", "Düştü")):
            y = 26 + i * 18
            p.setPen(Qt.NoPen)
            p.setBrush(QColor(DECISION_COLORS[key][1] if key != "Geçti" else "#97C459"))
            p.drawEllipse(QRectF(0, y + 3, 9, 9))
            p.setPen(QColor("#333"))
            p.drawText(QRectF(16, y, 120, 16), Qt.AlignLeft | Qt.AlignVCenter, key)
            p.drawText(QRectF(0, y, self.width() - 2, 16), Qt.AlignRight | Qt.AlignVCenter,
                       f"{self.counts[key]:,}".replace(",", "."))
        p.end()


# ---------------------------------------------------------------- metrik kartı

class MetricCard(QFrame):
    def __init__(self, title: str, tooltip: str = "", parent=None):
        super().__init__(parent)
        self.setObjectName("card")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(12, 7, 12, 7)
        lay.setSpacing(1)
        self.title = QLabel(title)
        self.title.setObjectName("muted")
        self.value = QLabel("–")
        self.value.setObjectName("metricValue")
        self.sub = QLabel("")
        self.sub.setObjectName("muted")
        self.sub.setWordWrap(True)
        for wdg in (self.title, self.value, self.sub):
            lay.addWidget(wdg)
        if tooltip:
            self.setToolTip(tooltip)

    def set(self, value: str, sub: str = "") -> None:
        self.value.setText(value)
        self.sub.setText(sub)


# ---------------------------------------------------------------- paket tablosu

FLAG_NAMES = {"S": "SYN", "A": "ACK", "F": "FIN", "R": "RST", "P": "PSH", "U": "URG"}


def flag_text(flags: str) -> str:
    return "+".join(FLAG_NAMES[f] for f in flags if f in FLAG_NAMES) or "bayraksız"


class PacketTableModel(QAbstractTableModel):
    HEADERS = ["No", "Zaman", "Tür", "Paket", "Hedef", "Kural", "Karar", "Gecikme"]

    def __init__(self, parent=None):
        super().__init__(parent)
        self.records = []

    def set_records(self, records) -> None:
        self.beginResetModel()
        self.records = records
        self.endResetModel()

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.records)

    def columnCount(self, parent=QModelIndex()):
        return len(self.HEADERS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return self.HEADERS[section]
        return None

    def data(self, index, role=Qt.DisplayRole):
        r = self.records[index.row()]
        col = index.column()
        if role == Qt.UserRole:                  # sıralama değeri
            return [r.no, r.time, r.type_name, r.label, r.dport,
                    r.sids[0] if r.sids else 0, r.decision,
                    r.latency_ms if r.latency_ms is not None else -1][col]
        if role == Qt.UserRole + 1:
            return r
        if role == Qt.TextAlignmentRole and col in (0, 1, 7):
            return int(Qt.AlignRight | Qt.AlignVCenter)
        if role == Qt.ForegroundRole and col in (0, 1):
            return QColor(MUTED)
        if role == Qt.ToolTipRole:
            return r.note
        if role != Qt.DisplayRole:
            return None
        if col == 0:
            return str(r.no)
        if col == 1:
            return f"{r.time:.3f}".replace(".", ",")
        if col == 2:
            return r.type_name
        if col == 3:
            return r.label
        if col == 4:
            return "ICMP" if r.proto == "icmp" else f"{r.proto.upper()} {r.dport}"
        if col == 5:
            return ", ".join(map(str, r.sids)) or "–"
        if col == 6:
            return r.decision
        if col == 7:
            return "–" if r.latency_ms is None else f"{r.latency_ms:.2f} ms".replace(".", ",")
        return None


class DecisionDelegate(QStyledItemDelegate):
    def paint(self, painter, option, index):
        text = index.data(Qt.DisplayRole)
        if text not in DECISION_COLORS:
            return super().paint(painter, option, index)
        self.initStyleOption(option, index)
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing)
        if option.state & QStyle.StateFlag.State_Selected:
            painter.fillRect(option.rect, QColor(ACCENT_LIGHT))
        bg, fg = DECISION_COLORS[text]
        fm = option.fontMetrics
        w = fm.horizontalAdvance(text) + 18
        r = QRectF(option.rect.left() + 6, option.rect.center().y() - 10, w, 20)
        painter.setPen(Qt.NoPen)
        painter.setBrush(QColor(bg))
        painter.drawRoundedRect(r, 10, 10)
        painter.setPen(QColor(fg))
        painter.drawText(r, Qt.AlignCenter, text)
        painter.restore()
