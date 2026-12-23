"""Suricata IPS Simülatörü'nü başlatır:  python main.py"""
import sys

from PySide6.QtWidgets import QApplication

from ui import style
from ui.main_window import MainWindow


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("Suricata IPS Simülatörü")
    style.apply(app)
    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
