"""Multicast panel: Tools -> Multicast.

Drive IGMP membership and multicast streams, and watch the result of IGMP
snooping (switches) and PIM forwarding (routers). Vendor neutral: it works on
the device model, so a host of any kind can join a group and any router can be
made a multicast router.
"""
from __future__ import annotations

from PySide6.QtWidgets import (QCheckBox, QComboBox, QGroupBox, QHBoxLayout, QHeaderView, QLabel,
                               QLineEdit, QPushButton, QSpinBox, QTableWidget, QTableWidgetItem,
                               QVBoxLayout, QWidget)
from PySide6.QtCore import QTimer

from ..i18n import tr

DEFAULT_GROUP = "239.1.1.1"


class MulticastPanel(QWidget):
    def __init__(self, window):
        super().__init__()
        self.window = window
        lay = QVBoxLayout(self)

        # -- membership + stream controls -------------------------------------------------
        box = QGroupBox(tr("Группы и потоки"))
        g = QVBoxLayout(box)
        row1 = QHBoxLayout()
        row1.addWidget(QLabel(tr("Узел:")))
        self.host = QComboBox()
        self.host.setMinimumWidth(120)
        row1.addWidget(self.host)
        row1.addWidget(QLabel(tr("Группа:")))
        self.group = QLineEdit(DEFAULT_GROUP)
        row1.addWidget(self.group, 1)
        b_join = QPushButton(tr("Вступить"))
        b_join.clicked.connect(self._join)
        b_leave = QPushButton(tr("Выйти"))
        b_leave.clicked.connect(self._leave)
        row1.addWidget(b_join)
        row1.addWidget(b_leave)
        g.addLayout(row1)

        row2 = QHBoxLayout()
        row2.addWidget(QLabel(tr("Источник:")))
        self.src = QComboBox()
        self.src.setMinimumWidth(120)
        row2.addWidget(self.src)
        row2.addWidget(QLabel(tr("Пакетов:")))
        self.count = QSpinBox()
        self.count.setRange(1, 100)
        self.count.setValue(5)
        row2.addWidget(self.count)
        b_send = QPushButton(tr("Запустить поток"))
        b_send.clicked.connect(self._send)
        row2.addWidget(b_send)
        row2.addStretch(1)
        g.addLayout(row2)

        row3 = QHBoxLayout()
        row3.addWidget(QLabel(tr("Маршрутизатор:")))
        self.router = QComboBox()
        self.router.setMinimumWidth(120)
        self.router.currentIndexChanged.connect(self._router_changed)
        row3.addWidget(self.router)
        self.mroute_chk = QCheckBox(tr("IP multicast-routing (PIM)"))
        self.mroute_chk.toggled.connect(self._toggle_routing)
        row3.addWidget(self.mroute_chk)
        row3.addStretch(1)
        g.addLayout(row3)
        lay.addWidget(box)

        # -- membership table ------------------------------------------------------------
        lay.addWidget(QLabel(tr("Членство и принятые пакеты:")))
        self.members = QTableWidget(0, 3)
        self.members.setHorizontalHeaderLabels([tr("Узел"), tr("Группы"), tr("Принято")])
        self.members.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.members.verticalHeader().setVisible(False)
        self.members.setEditTriggers(QTableWidget.NoEditTriggers)
        lay.addWidget(self.members, 1)

        # -- snooping / mroute state ------------------------------------------------------
        lay.addWidget(QLabel(tr("IGMP snooping и таблица multicast-маршрутизации:")))
        self.state = QTableWidget(0, 4)
        self.state.setHorizontalHeaderLabels(
            [tr("Устройство"), tr("Роль"), tr("Группа"), tr("Порты")])
        self.state.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.state.verticalHeader().setVisible(False)
        self.state.setEditTriggers(QTableWidget.NoEditTriggers)
        lay.addWidget(self.state, 1)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._refresh_tables)
        self._timer.start(1000)
        self.refresh()

    @property
    def topo(self):
        return self.window.topology

    def shutdown(self):
        self._timer.stop()

    def _hosts(self):
        return [d for d in self.topo.devices.values() if d.category in ("pc", "server")]

    def _routers(self):
        return [d for d in self.topo.devices.values() if hasattr(d, "mcast_routing")]

    def refresh(self):
        self._fill(self.host, [d.name for d in self._hosts()])
        self._fill(self.src, [d.name for d in self._hosts()])
        self._fill(self.router, [d.name for d in self._routers()])
        self._router_changed()
        self._refresh_tables()

    def _fill(self, combo, names):
        cur = combo.currentText()
        combo.blockSignals(True)
        combo.clear()
        combo.addItems(names)
        if cur:
            i = combo.findText(cur)
            if i >= 0:
                combo.setCurrentIndex(i)
        combo.blockSignals(False)

    def _dev(self, name):
        return self.topo.devices.get(name) or next(
            (d for d in self.topo.devices.values() if d.name == name), None)

    # -- actions ------------------------------------------------------------------------
    def _join(self):
        d = self._dev(self.host.currentText())
        g = self.group.text().strip()
        if d is None or not g:
            return
        if ":" in g and hasattr(d, "join_group6"):
            d.join_group6(g)
        elif hasattr(d, "join_group"):
            d.join_group(g)

    def _leave(self):
        d = self._dev(self.host.currentText())
        g = self.group.text().strip()
        if d is None or not g:
            return
        if ":" in g and hasattr(d, "leave_group6"):
            d.leave_group6(g)
        elif hasattr(d, "leave_group"):
            d.leave_group(g)

    def _send(self):
        d = self._dev(self.src.currentText())
        g = self.group.text().strip()
        if d is None or not g:
            return
        if ":" in g and hasattr(d, "send_multicast6"):
            d.send_multicast6(g, count=self.count.value(), interval_ms=1000.0)
        elif hasattr(d, "send_multicast"):
            d.send_multicast(g, count=self.count.value(), interval_ms=1000.0)

    def _router_changed(self):
        d = self._dev(self.router.currentText())
        self.mroute_chk.blockSignals(True)
        self.mroute_chk.setChecked(bool(getattr(d, "mcast_routing", False)) or
                                   bool(getattr(d, "mcast_routing6", False)))
        self.mroute_chk.setEnabled(d is not None)
        self.mroute_chk.blockSignals(False)

    def _toggle_routing(self, on):
        d = self._dev(self.router.currentText())
        if d is not None and hasattr(d, "mcast_routing"):
            d.mcast_routing = bool(on)
            if hasattr(d, "mcast_routing6"):
                d.mcast_routing6 = bool(on)
            if not on:
                d.mroute.clear()
                if hasattr(d, "mroute6"):
                    d.mroute6.clear()

    # -- tables -------------------------------------------------------------------------
    def _refresh_tables(self):
        try:
            self._fill_members()
            self._fill_state()
        except RuntimeError:
            self._timer.stop()

    def _fill_members(self):
        hosts = [d for d in self._hosts() if getattr(d, "mcast_groups", None)]
        self.members.setRowCount(len(hosts))
        for i, d in enumerate(hosts):
            groups = ", ".join(sorted(str(g) for g in d.mcast_groups))
            rx = ", ".join(f"{k}:{v}" for k, v in sorted(d.mcast_rx.items())) or "—"
            for col, text in enumerate([d.name, groups, rx]):
                self.members.setItem(i, col, QTableWidgetItem(text))

    def _fill_state(self):
        rows = []
        for d in self.topo.devices.values():
            snoop = getattr(d, "mcast_snoop", None)
            if snoop:
                for (vlan, mac), ports in snoop.items():
                    pnames = ", ".join(sorted(p.name for p in ports)) or "—"
                    rows.append((d.name, tr("коммутатор (snooping)"), f"VLAN {vlan} / {mac}", pnames))
            mroute = getattr(d, "mroute", None)
            if mroute and getattr(d, "mcast_routing", False):
                for grp, ports in mroute.items():
                    pnames = ", ".join(sorted(p.name for p in ports)) or "—"
                    rows.append((d.name, tr("маршрутизатор (PIM)"), str(grp), pnames))
        self.state.setRowCount(len(rows))
        for i, cells in enumerate(rows):
            for col, text in enumerate(cells):
                self.state.setItem(i, col, QTableWidgetItem(text))
