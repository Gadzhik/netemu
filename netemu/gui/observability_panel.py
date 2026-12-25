"""Observability panel: Tools -> Observability.

Three tabs, vendor neutral:
- Flows (NetFlow): watch IP flows across the network and the top talkers.
- Interfaces: live per-port frame counters (telemetry).
- Connectivity doctor: diagnose why a source cannot reach a destination.
"""
from __future__ import annotations

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (QComboBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
                               QPlainTextEdit, QPushButton, QTableWidget, QTableWidgetItem,
                               QTabWidget, QVBoxLayout, QWidget)

from ..core import observability as obs
from ..i18n import tr


def _human_bytes(n: int) -> str:
    for unit, div in (("MB", 1_000_000), ("KB", 1_000)):
        if n >= div:
            return f"{n / div:.1f} {unit}"
    return f"{n} B"


class ObservabilityPanel(QWidget):
    def __init__(self, window):
        super().__init__()
        self.window = window
        lay = QVBoxLayout(self)
        self.tabs = QTabWidget()
        lay.addWidget(self.tabs)
        self.tabs.addTab(self._build_flows_tab(), tr("Потоки (NetFlow)"))
        self.tabs.addTab(self._build_iface_tab(), tr("Интерфейсы"))
        self.tabs.addTab(self._build_doctor_tab(), tr("Диагностика связности"))
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(1000)
        self.refresh()

    @property
    def topo(self):
        return self.window.topology

    def shutdown(self):
        self._timer.stop()

    def _tick(self):
        try:
            if self.tabs.currentIndex() == 0:
                self._refresh_flows()
            elif self.tabs.currentIndex() == 1:
                self._refresh_ifaces()
        except RuntimeError:
            self._timer.stop()

    def refresh(self):
        self._fill_devices(self.doc_dev)
        self._refresh_flows()
        self._refresh_ifaces()

    def _fill_devices(self, combo: QComboBox):
        cur = combo.currentText()
        combo.blockSignals(True)
        combo.clear()
        combo.addItems([d.name for d in self.topo.devices.values()])
        if cur:
            i = combo.findText(cur)
            if i >= 0:
                combo.setCurrentIndex(i)
        combo.blockSignals(False)

    # ---------------------------------------------------------------- flows tab
    def _build_flows_tab(self) -> QWidget:
        w = QWidget()
        v = QVBoxLayout(w)
        row = QHBoxLayout()
        self.flow_start = QPushButton(tr("Старт"))
        self.flow_start.clicked.connect(self._toggle_flows)
        b_clear = QPushButton(tr("Очистить"))
        b_clear.clicked.connect(self._clear_flows)
        row.addWidget(self.flow_start)
        row.addWidget(b_clear)
        self.flow_status = QLabel()
        row.addWidget(self.flow_status, 1)
        v.addLayout(row)
        self.flow_table = QTableWidget(0, 5)
        self.flow_table.setHorizontalHeaderLabels(
            [tr("Источник"), tr("Назначение"), tr("Протокол"), tr("Пакеты"), tr("Объём")])
        self.flow_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.flow_table.verticalHeader().setVisible(False)
        self.flow_table.setEditTriggers(QTableWidget.NoEditTriggers)
        v.addWidget(self.flow_table, 1)
        return w

    def _toggle_flows(self):
        c = obs.collector(self.topo)
        if c.running:
            c.stop()
        else:
            c.start()
        self._refresh_flows()

    def _clear_flows(self):
        obs.collector(self.topo).clear()
        self._refresh_flows()

    def _refresh_flows(self):
        c = obs.collector(self.topo)
        self.flow_start.setText(tr("Стоп") if c.running else tr("Старт"))
        self.flow_status.setText(
            tr("Сбор потоков идёт — показаны крупнейшие.") if c.running
            else tr("Сбор остановлен. Нажмите «Старт» и создайте трафик."))
        talkers = c.top_talkers(100)
        self.flow_table.setRowCount(len(talkers))
        for i, f in enumerate(talkers):
            cells = [f.src if not f.sport else f"{f.src}:{f.sport}",
                     f.dst if not f.dport else f"{f.dst}:{f.dport}",
                     f.proto, str(f.packets), _human_bytes(f.bytes)]
            for col, text in enumerate(cells):
                self.flow_table.setItem(i, col, QTableWidgetItem(text))

    # ----------------------------------------------------------- interfaces tab
    def _build_iface_tab(self) -> QWidget:
        w = QWidget()
        v = QVBoxLayout(w)
        v.addWidget(QLabel(tr("Счётчики кадров по интерфейсам (обновляется в реальном времени):")))
        self.iface_table = QTableWidget(0, 5)
        self.iface_table.setHorizontalHeaderLabels(
            [tr("Устройство"), tr("Порт"), tr("Отправлено"), tr("Принято"), tr("Линк")])
        self.iface_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.iface_table.verticalHeader().setVisible(False)
        self.iface_table.setEditTriggers(QTableWidget.NoEditTriggers)
        v.addWidget(self.iface_table, 1)
        return w

    def _refresh_ifaces(self):
        stats = obs.interface_stats(self.topo)
        self.iface_table.setRowCount(len(stats))
        for i, s in enumerate(stats):
            cells = [s.device, s.port, str(s.tx_frames), str(s.rx_frames),
                     tr("да") if s.up else tr("нет")]
            for col, text in enumerate(cells):
                self.iface_table.setItem(i, col, QTableWidgetItem(text))

    # --------------------------------------------------------------- doctor tab
    def _build_doctor_tab(self) -> QWidget:
        w = QWidget()
        v = QVBoxLayout(w)
        v.addWidget(QLabel(tr("«Доктор связности» проверяет, доходит ли трафик, и объясняет, где он теряется.")))
        row = QHBoxLayout()
        row.addWidget(QLabel(tr("Откуда:")))
        self.doc_dev = QComboBox()
        self.doc_dev.setMinimumWidth(140)
        row.addWidget(self.doc_dev)
        row.addWidget(QLabel(tr("Куда (IP):")))
        self.doc_dst = QLineEdit()
        self.doc_dst.setPlaceholderText("192.168.2.10")
        row.addWidget(self.doc_dst, 1)
        b = QPushButton(tr("Диагностировать"))
        b.clicked.connect(self._diagnose)
        row.addWidget(b)
        v.addLayout(row)
        self.doc_out = QPlainTextEdit()
        self.doc_out.setReadOnly(True)
        v.addWidget(self.doc_out, 1)
        return w

    def _diagnose(self):
        src = self.doc_dev.currentText().strip()
        dst = self.doc_dst.text().strip()
        if not src or not dst:
            self.doc_out.setPlainText(tr("Выберите источник и укажите IP назначения."))
            return
        self.doc_out.setPlainText(tr("Проверяю…"))
        ok, msgs = obs.connectivity_report(self.topo, src, dst)
        if ok:
            self.doc_out.setPlainText("✅ " + tr("{dst} доступен с {src}.", dst=dst, src=src))
        else:
            lines = ["❌ " + tr("{dst} недоступен с {src}. Вероятные причины:", dst=dst, src=src)]
            lines += ["  • " + m for m in msgs]
            self.doc_out.setPlainText("\n".join(lines))
