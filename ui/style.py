"""Renkler ve Qt stil sayfası."""
from PySide6.QtGui import QColor, QFont, QPalette

# Karar renkleri: (arka plan, yazı)
DECISION_COLORS = {
    "Geçti": ("#EAF3DE", "#27500A"),
    "Uyarı": ("#FAEEDA", "#633806"),
    "Düştü": ("#FCEBEB", "#791F1F"),
}
ACCENT = "#3C3489"
ACCENT_LIGHT = "#EEEDFE"
MUTED = "#6B6B6B"
BORDER = "#DADADA"
SURFACE = "#FFFFFF"
PAGE = "#F6F6F4"
MONO = "DejaVu Sans Mono"

QSS = f"""
QWidget {{ font-size: 10pt; color: #222; }}
QMainWindow, QTabWidget::pane, #page {{ background: {PAGE}; }}
QTabWidget::pane {{ border: none; }}
QTabBar::tab {{ background: transparent; padding: 8px 18px; margin-right: 4px;
               border-bottom: 2px solid transparent; color: {MUTED}; font-size: 10.5pt; }}
QTabBar::tab:selected {{ color: {ACCENT}; border-bottom: 2px solid {ACCENT}; }}
QTabBar::tab:hover {{ color: #222; }}

#card {{ background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 10px; }}
#title {{ font-size: 15pt; font-weight: 600; }}
#subtitle, #muted {{ color: {MUTED}; }}
#sectionTitle {{ font-weight: 600; font-size: 10.5pt; }}
#metricValue {{ font-size: 17pt; font-weight: 700; color: #222; }}
QTreeWidget::item {{ padding: 4px 2px; }}
#note {{ background: #F1F0EA; border-radius: 8px; padding: 8px 10px; color: #444; }}

QPushButton {{ background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 8px;
              padding: 7px 14px; }}
QPushButton:hover {{ border-color: #9A9A9A; }}
QPushButton:disabled {{ color: #AAA; }}
QPushButton#primary {{ background: {ACCENT}; color: white; border: none; font-weight: 600; }}
QPushButton#primary:hover {{ background: #26215C; }}
QPushButton#primary:disabled {{ background: #B9B6E0; }}
QPushButton#category {{ padding: 10px 16px; font-weight: 600; text-align: left; }}
QPushButton#category:checked {{ background: {ACCENT_LIGHT}; border: 1px solid {ACCENT}; color: {ACCENT}; }}

QPushButton#segment {{ border-radius: 0; padding: 6px 18px; margin: 0; }}
QPushButton#segment:checked {{ background: {ACCENT}; color: white; border-color: {ACCENT}; }}
QPushButton#segmentLeft {{ border-top-right-radius: 0; border-bottom-right-radius: 0; padding: 6px 18px; }}
QPushButton#segmentRight {{ border-top-left-radius: 0; border-bottom-left-radius: 0; padding: 6px 18px; }}
QPushButton#segmentLeft:checked, QPushButton#segmentRight:checked {{
    background: {ACCENT}; color: white; border-color: {ACCENT}; }}

QTableView, QTreeWidget, QListWidget, QTextBrowser, QPlainTextEdit, QTableWidget {{
    background: {SURFACE}; border: 1px solid {BORDER}; border-radius: 8px;
    selection-background-color: {ACCENT_LIGHT}; selection-color: #222; }}
QHeaderView::section {{ background: #FAFAF8; border: none; border-bottom: 1px solid {BORDER};
                        padding: 6px; font-weight: 600; color: #444; }}
QTableView {{ gridline-color: #EFEFEF; }}
QListWidget::item {{ padding: 8px; border-bottom: 1px solid #F0F0F0; }}
QListWidget::item:selected {{ background: {ACCENT_LIGHT}; color: #222; }}
QComboBox {{ border: 1px solid {BORDER}; border-radius: 6px; padding: 3px 8px; background: white; }}
QToolTip {{ background: #222; color: white; border: none; padding: 6px; }}
"""


def apply(app) -> None:
    app.setStyle("Fusion")
    pal = app.palette()
    pal.setColor(QPalette.Window, QColor(PAGE))
    pal.setColor(QPalette.Base, QColor(SURFACE))
    pal.setColor(QPalette.Highlight, QColor(ACCENT_LIGHT))
    pal.setColor(QPalette.HighlightedText, QColor("#222222"))
    app.setPalette(pal)
    font = QFont()
    font.setFamilies(["Ubuntu Sans", "Ubuntu", "Noto Sans", "DejaVu Sans", "Segoe UI", "Arial"])
    font.setPointSize(10)
    app.setFont(font)
    app.setStyleSheet(QSS)
