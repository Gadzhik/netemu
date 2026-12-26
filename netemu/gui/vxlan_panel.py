"""VXLAN panel: Tools -> VXLAN.

Configure VTEPs on switches: map a VNI to a local VLAN, set the VTEP source IP
and the list of remote VTEP peers (ingress replication). Vendor neutral -- it
edits the switch model, so any switch can be a VTEP. Watch the flood-and-learn
remote-MAC table fill as the overlay carries traffic.
"""
from __future__ import annotations

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (QCheckBox, QComboBox, QGroupBox, QHBoxLayout, QHeaderView, QLabel,
                               QLineEdit, QMessageBox, QPushButton, QSpinBox, QTableWidget,
                               QTableWidgetItem, QVBoxLayout, QWidget)

from ..i18n import tr


def _ips(text):
    from ..core.addresses import IPv4Address
    out = []
    for part in text.replace(";", ",").split(","):
        part = part.strip()
        if part:
            out.append(IPv4Address(part))
    return out


class VxlanPanel(QWidget):
    def __init__(self, window):
        super().__init__()
        self.window = window
        lay = QVBoxLayout(self)

        row = QHBoxLayout()
        row.addWidget(QLabel(tr("Коммутатор (VTEP):")))
        self.sw = QComboBox()
        self.sw.setMinimumWidth(140)
        self.sw.currentIndexChanged.connect(self._sw_changed)
        row.addWidget(self.sw)
        row.addWidget(QLabel(tr("Источник VTEP (IP):")))
        self.src = QLineEdit()
        self.src.setPlaceholderText("10.0.0.1")
        row.addWidget(self.src, 1)
        b_src = QPushButton(tr("Задать"))
        b_src.clicked.connect(self._set_src)
        row.addWidget(b_src)
        self.evpn_chk = QCheckBox(tr("EVPN (анонс MAC/IP, подавление ARP)"))
        self.evpn_chk.toggled.connect(self._toggle_evpn)
        row.addWidget(self.evpn_chk)
        lay.addLayout(row)

        box = QGroupBox(tr("Добавить отображение VNI"))
        g = QHBoxLayout(box)
        g.addWidget(QLabel("VNI:"))
        self.vni = QSpinBox()
        self.vni.setRange(1, 16_000_000)
        self.vni.setValue(5000)
        g.addWidget(self.vni)
        g.addWidget(QLabel("VLAN:"))
        self.vlan = QSpinBox()
        self.vlan.setRange(1, 4094)
        self.vlan.setValue(10)
        g.addWidget(self.vlan)
        g.addWidget(QLabel(tr("Пиры (IP через запятую):")))
        self.peers = QLineEdit()
        self.peers.setPlaceholderText("10.0.0.2, 10.0.0.3")
        g.addWidget(self.peers, 1)
        b_add = QPushButton(tr("Добавить"))
        b_add.clicked.connect(self._add)
        g.addWidget(b_add)
        lay.addWidget(box)

        gwbox = QGroupBox(tr("Распределённый anycast-шлюз (IRB между VNI)"))
        gw = QHBoxLayout(gwbox)
        gw.addWidget(QLabel(tr("MAC шлюза:")))
        self.gwmac = QLineEdit()
        self.gwmac.setPlaceholderText("0000.0c9f.f001")
        self.gwmac.setMaximumWidth(140)
        self.gwmac.editingFinished.connect(self._set_gwmac)
        gw.addWidget(self.gwmac)
        gw.addWidget(QLabel("VLAN:"))
        self.gwvlan = QSpinBox()
        self.gwvlan.setRange(1, 4094)
        self.gwvlan.setValue(10)
        gw.addWidget(self.gwvlan)
        gw.addWidget(QLabel(tr("Адрес шлюза:")))
        self.gwaddr = QLineEdit()
        self.gwaddr.setPlaceholderText("192.168.10.1/24")
        gw.addWidget(self.gwaddr, 1)
        b_gw = QPushButton(tr("Добавить"))
        b_gw.clicked.connect(self._add_gw)
        gw.addWidget(b_gw)
        lay.addWidget(gwbox)

        lay.addWidget(QLabel(tr("Отображения VNI на этом VTEP:")))
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["VNI", "VLAN", tr("Anycast-шлюз"), tr("Пиры"), ""])
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.table.verticalHeader().setVisible(False)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        lay.addWidget(self.table, 1)

        lay.addWidget(QLabel(tr("Выученные удалённые MAC (flood-and-learn):")))
        self.learned = QTableWidget(0, 3)
        self.learned.setHorizontalHeaderLabels(["VNI", tr("MAC"), tr("Удалённый VTEP")])
        self.learned.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.learned.verticalHeader().setVisible(False)
        self.learned.setEditTriggers(QTableWidget.NoEditTriggers)
        lay.addWidget(self.learned, 1)

        lay.addWidget(QLabel(tr("Маршруты EVPN (тип-3 BUM-членство, тип-5 IP-префикс):")))
        self.routes = QTableWidget(0, 3)
        self.routes.setHorizontalHeaderLabels([tr("Тип"), tr("VNI / префикс"), tr("Удалённый VTEP")])
        self.routes.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.routes.verticalHeader().setVisible(False)
        self.routes.setEditTriggers(QTableWidget.NoEditTriggers)
        lay.addWidget(self.routes, 1)

        self._timer = QTimer(self)
        self._timer.timeout.connect(self._refresh_learned)
        self._timer.start(1000)
        self.refresh()

    @property
    def topo(self):
        return self.window.topology

    def shutdown(self):
        self._timer.stop()

    def _switches(self):
        return [d for d in self.topo.devices.values() if hasattr(d, "vxlan") and hasattr(d, "mac_table")]

    def _dev(self):
        name = self.sw.currentText()
        return next((d for d in self._switches() if d.name == name), None)

    def refresh(self):
        cur = self.sw.currentText()
        self.sw.blockSignals(True)
        self.sw.clear()
        self.sw.addItems([d.name for d in self._switches()])
        if cur:
            i = self.sw.findText(cur)
            if i >= 0:
                self.sw.setCurrentIndex(i)
        self.sw.blockSignals(False)
        self._sw_changed()

    def _sw_changed(self):
        d = self._dev()
        self.src.setText(str(d.vtep_src) if d is not None and d.vtep_src is not None else "")
        self.gwmac.setText(getattr(d, "anycast_mac", "") if d is not None else "")
        self.evpn_chk.blockSignals(True)
        self.evpn_chk.setChecked(bool(getattr(d, "evpn", False)))
        self.evpn_chk.setEnabled(d is not None)
        self.evpn_chk.blockSignals(False)
        self._fill_table()
        self._refresh_learned()

    def _toggle_evpn(self, on):
        d = self._dev()
        if d is not None:
            d.evpn = bool(on)
            self.window.ctl.engine.emit("device_changed", d)

    def _set_gwmac(self):
        d = self._dev()
        text = self.gwmac.text().strip()
        if d is None or not text:
            return
        try:
            from ..core.addresses import MacAddress
            MacAddress.parse(text)
        except ValueError:
            QMessageBox.warning(self, tr("VXLAN"), tr("Неверный MAC-адрес."))
            return
        d.anycast_mac = text
        d._apply_anycast_gw()
        self.window.ctl.engine.emit("device_changed", d)

    def _add_gw(self):
        d = self._dev()
        if d is None:
            return
        try:
            from ..core.addresses import IPv4Interface
            addr = self.gwaddr.text().strip()
            IPv4Interface(addr)
        except ValueError:
            QMessageBox.warning(self, tr("VXLAN"), tr("Неверный IP-адрес."))
            return
        d.set_anycast_gw(self.gwvlan.value(), addr)
        self.window.ctl.engine.emit("device_changed", d)
        self._fill_table()

    def _remove_gw(self, vlan):
        d = self._dev()
        if d is not None:
            d.set_anycast_gw(vlan, None)
            self.window.ctl.engine.emit("device_changed", d)
            self._fill_table()

    def _set_src(self):
        d = self._dev()
        if d is None:
            return
        text = self.src.text().strip()
        try:
            from ..core.addresses import IPv4Address
            d.vtep_src = IPv4Address(text) if text else None
        except ValueError:
            QMessageBox.warning(self, tr("VXLAN"), tr("Неверный IP-адрес."))
        self.window.ctl.engine.emit("device_changed", d)

    def _add(self):
        d = self._dev()
        if d is None:
            return
        try:
            peers = _ips(self.peers.text())
        except ValueError:
            QMessageBox.warning(self, tr("VXLAN"), tr("Неверный IP-адрес."))
            return
        vlan = self.vlan.value()
        if vlan not in d.vlans:
            d.add_vlan(vlan)
        d.vxlan[self.vni.value()] = {"vlan": vlan, "peers": peers}
        self.window.ctl.engine.emit("device_changed", d)
        self._fill_table()

    def _remove(self, vni):
        d = self._dev()
        if d is not None:
            d.vxlan.pop(vni, None)
            d.vxlan_remote = {k: v for k, v in d.vxlan_remote.items() if k[0] != vni}
            self.window.ctl.engine.emit("device_changed", d)
            self._fill_table()

    def _fill_table(self):
        d = self._dev()
        items = sorted((d.vxlan.items() if d is not None else []))
        self.table.setRowCount(len(items))
        for i, (vni, cfg) in enumerate(items):
            peers = ", ".join(str(p) for p in cfg.get("peers", []))
            vlan = cfg.get("vlan")
            gw = (d.anycast_gw.get(vlan, "") if d is not None else "")
            self.table.setItem(i, 0, QTableWidgetItem(str(vni)))
            self.table.setItem(i, 1, QTableWidgetItem(str(vlan)))
            self.table.setItem(i, 2, QTableWidgetItem(gw))
            self.table.setItem(i, 3, QTableWidgetItem(peers))
            btn = QPushButton(tr("Удалить"))
            btn.clicked.connect(lambda _=False, v=vni: self._remove(v))
            self.table.setCellWidget(i, 4, btn)

    def _refresh_learned(self):
        try:
            d = self._dev()
            rows = sorted((d.vxlan_remote.items() if d is not None else []), key=lambda kv: (kv[0][0], str(kv[0][1])))
            self.learned.setRowCount(len(rows))
            for i, ((vni, mac), peer) in enumerate(rows):
                self.learned.setItem(i, 0, QTableWidgetItem(str(vni)))
                self.learned.setItem(i, 1, QTableWidgetItem(str(mac)))
                self.learned.setItem(i, 2, QTableWidgetItem(str(peer)))
            self._refresh_routes(d)
        except RuntimeError:
            self._timer.stop()

    def _refresh_routes(self, d):
        rt = []
        for vni in sorted(getattr(d, "evpn_imet", {}) if d is not None else {}):
            for peer in sorted(d.evpn_imet[vni], key=str):
                rt.append(("type-3", str(vni), str(peer)))
        for prefix, peer in sorted((d.evpn_type5.items() if d is not None else [])):
            rt.append(("type-5", prefix, str(peer)))
        self.routes.setRowCount(len(rt))
        for i, (kind, where, peer) in enumerate(rt):
            self.routes.setItem(i, 0, QTableWidgetItem(kind))
            self.routes.setItem(i, 1, QTableWidgetItem(where))
            self.routes.setItem(i, 2, QTableWidgetItem(peer))
