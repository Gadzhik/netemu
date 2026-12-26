"""QoS panel: Tools -> QoS queues.

Visualise the QoS policies in effect: for every interface that has a
service-policy, show each traffic class with its live matched / dropped /
byte counters and a drop-rate bar. Vendor neutral -- it reads the
``device.qos`` policies and the per-port ``qos_in`` / ``qos_out`` bindings
that every dialect fills in, so it works for Cisco, Huawei, Juniper,
MikroTik and Extreme alike.
"""
from __future__ import annotations

from PySide6.QtCore import QTimer
from PySide6.QtGui import QColor
from PySide6.QtWidgets import (QComboBox, QHBoxLayout, QHeaderView, QLabel, QProgressBar,
                               QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)

from ..i18n import tr


def _human_bytes(n: int) -> str:
    for unit, div in (("MB", 1_000_000), ("KB", 1_000)):
        if n >= div:
            return f"{n / div:.1f} {unit}"
    return f"{n} B"


class QosPanel(QWidget):
    def __init__(self, window):
        super().__init__()
        self.window = window
        lay = QVBoxLayout(self)
        row = QHBoxLayout()
        row.addWidget(QLabel(tr("Устройство:")))
        self.dev = QComboBox()
        self.dev.currentIndexChanged.connect(self._refresh_table)
        row.addWidget(self.dev, 1)
        lay.addLayout(row)
        self.table = QTableWidget(0, 8)
        self.table.setHorizontalHeaderLabels([tr("Интерфейс"), tr("Направление"), tr("Политика"),
                                              tr("Класс трафика"), tr("Пропущено"), tr("Отброшено"), tr("Потери"),
                                              tr("Очередь шейпера")])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        lay.addWidget(self.table)
        self.hint = QLabel(tr("Полоса показывает долю отброшенных пакетов класса (перегрузка очереди)."))
        self.hint.setWordWrap(True)
        lay.addWidget(self.hint)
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
            self._refresh_table()
        except RuntimeError:
            self._timer.stop()

    def _qos_devices(self):
        return [d for d in self.topo.devices.values() if getattr(d, "qos", None)]

    def refresh(self):
        cur = self.dev.currentText()
        self.dev.blockSignals(True)
        self.dev.clear()
        self.dev.addItems([d.name for d in self._qos_devices()])
        if cur:
            i = self.dev.findText(cur)
            if i >= 0:
                self.dev.setCurrentIndex(i)
        self.dev.blockSignals(False)
        self._refresh_table()

    def _dev(self):
        name = self.dev.currentText()
        return next((d for d in self.topo.devices.values() if d.name == name), None)

    def _rows(self, dev):
        """(iface, direction, policy, QosClass) for every bound service-policy."""
        out = []
        for p in dev.ports.values():
            for direction, attr in (("in", "qos_in"), ("out", "qos_out")):
                pname = getattr(p, attr, None)
                pol = dev.qos.get(pname) if pname else None
                if pol is None:
                    continue
                for c in pol.classes:
                    out.append((p.name, direction, pname, c))
        return out

    def _refresh_table(self):
        dev = self._dev()
        rows = self._rows(dev) if dev is not None else []
        self.table.setRowCount(len(rows))
        for r, (iface, direction, pname, c) in enumerate(rows):
            total = c.matched or 0
            dropped = c.dropped or 0
            loss = (dropped / total) if total else 0.0
            cells = [iface, tr("на входе") if direction == "in" else tr("на выходе"), pname, c.name,
                     str(total), str(dropped)]
            for col, text in enumerate(cells):
                self.table.setItem(r, col, QTableWidgetItem(text))
            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setValue(int(round(loss * 100)))
            bar.setFormat(f"{loss * 100:.0f}%  ({_human_bytes(c.bytes or 0)})")
            colour = "#e53935" if loss > 0.25 else "#fb8c00" if loss > 0.02 else "#43a047"
            bar.setStyleSheet(f"QProgressBar::chunk {{ background: {colour}; }}")
            self.table.setCellWidget(r, 6, bar)
            self.table.setCellWidget(r, 7, self._queue_cell(dev, iface, direction, pname, c))
        if not rows:
            self.table.setRowCount(1)
            item = QTableWidgetItem(tr("Нет настроенных QoS-политик на интерфейсах этого устройства."))
            item.setForeground(QColor("#9e9e9e"))
            self.table.setItem(0, 0, item)
            self.table.setSpan(0, 0, 1, 8)

    def _queue_cell(self, dev, iface, direction, pname, c):
        """Live shaper-queue gauge: fills as packets buffer and drains at the shaped rate."""
        rate = getattr(c, "shape_bps", None)
        if not rate:
            item = QLabel("—")
            item.setStyleSheet("color: #9e9e9e;")
            return item
        from ..core.security.qos import SHAPE_MAX_BUFFER_MS, shaper_backlog
        now = self.topo.engine.now
        backlog = shaper_backlog(dev, iface, direction, pname, c.name, rate, now)
        cap = max(1, int(SHAPE_MAX_BUFFER_MS / 1000.0 * rate / 8))
        bar = QProgressBar()
        bar.setRange(0, 100)
        bar.setValue(int(round(min(1.0, backlog / cap) * 100)))
        bar.setFormat(f"{_human_bytes(backlog)}  ({getattr(c, 'shaped', 0)} shaped)")
        fill = backlog / cap
        colour = "#e53935" if fill > 0.8 else "#fb8c00" if fill > 0.3 else "#1e88e5"
        bar.setStyleSheet(f"QProgressBar::chunk {{ background: {colour}; }}")
        return bar
