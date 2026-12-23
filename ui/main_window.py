"""Ana pencere: Simülatör, Lab senaryoları ve Kurallar sekmeleri."""
from PySide6.QtWidgets import QMainWindow, QTabWidget

from engine.simulator import Simulator

from .rules_tab import RulesTab
from .scenarios_tab import ScenariosTab
from .simulator_tab import SimulatorTab


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("Suricata IPS Simülatörü")
        self.resize(1440, 900)
        self.sim = Simulator()

        self.tabs = QTabWidget()
        self.sim_tab = SimulatorTab(self.sim)
        self.scenarios_tab = ScenariosTab()
        self.rules_tab = RulesTab(self.sim)
        self.tabs.addTab(self.sim_tab, "Simülatör")
        self.tabs.addTab(self.scenarios_tab, "Lab senaryoları")
        self.tabs.addTab(self.rules_tab, "Kurallar")
        self.setCentralWidget(self.tabs)

        self.rules_tab.rules_changed.connect(self.sim_tab.rerun_if_possible)
        self.scenarios_tab.open_run.connect(self._open_run)

    def _open_run(self, run, caption: str) -> None:
        self.sim_tab.show_result(run, caption)
        self.tabs.setCurrentWidget(self.sim_tab)
