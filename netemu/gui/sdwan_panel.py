"""SD-WAN / SRv6 panel: Tools -> SD-WAN and SRv6.

Two vendor-neutral config surfaces on one panel, selected per router:

* **SD-WAN** -- policy-based path selection over several WAN uplinks. Each policy
  matches a destination prefix and lists ordered paths (an on-link next hop with a
  measured loss / latency and an SLA bound). The router forwards on the first path
  whose SLA is met; raise a path's loss or latency past its SLA and watch traffic
  fail over to the next path (the ``★`` marks the path currently in use).
* **SRv6** -- segment routing over IPv6. Set a locator and define policies that steer
  a destination prefix through an ordered list of segment IDs (waypoint End SIDs).
  The live counters show steered / endpoint / decapsulated packets.
"""
from __future__ import annotations

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (QCheckBox, QComboBox, QDoubleSpinBox, QGroupBox, QHBoxLayout, QHeaderView,
                               QLabel, QLineEdit, QMessageBox, QPushButton, QTableWidget,
                               QTableWidgetItem, QVBoxLayout, QWidget)

from ..i18n import tr


class SdwanPanel(QWidget):
    def __init__(self, window):
        super().__init__()
        self.window = window
        lay = QVBoxLayout(self)
        row = QHBoxLayout()
        row.addWidget(QLabel(tr("Маршрутизатор:")))
        self.dev = QComboBox()
        self.dev.setMinimumWidth(140)
        self.dev.currentIndexChanged.connect(self._dev_changed)
        row.addWidget(self.dev, 1)
        lay.addLayout(row)
        lay.addWidget(self._sdwan_box())
        lay.addWidget(self._srv6_box())
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._tick)
        self._timer.start(1000)
        self.refresh()

    # -- SD-WAN section ------------------------------------------------------------------------
    def _sdwan_box(self) -> QGroupBox:
        box = QGroupBox(tr("SD-WAN: выбор пути по политике и SLA"))
        v = QVBoxLayout(box)
        add = QHBoxLayout()
        add.addWidget(QLabel(tr("Политика:")))
        self.pol_name = QLineEdit()
        self.pol_name.setPlaceholderText("DC")
        add.addWidget(self.pol_name)
        add.addWidget(QLabel(tr("Префикс назначения:")))
        self.pol_match = QLineEdit()
        self.pol_match.setPlaceholderText("10.9.0.0/16")
        add.addWidget(self.pol_match, 1)
        b = QPushButton(tr("Добавить политику"))
        b.clicked.connect(self._add_policy)
        add.addWidget(b)
        v.addLayout(add)

        add2 = QHBoxLayout()
        add2.addWidget(QLabel(tr("Путь в политику:")))
        self.path_pol = QComboBox()
        add2.addWidget(self.path_pol)
        add2.addWidget(QLabel(tr("Шлюз:")))
        self.path_nh = QLineEdit()
        self.path_nh.setPlaceholderText("203.0.113.2")
        add2.addWidget(self.path_nh)
        add2.addWidget(QLabel(tr("Транспорт:")))
        self.path_label = QLineEdit()
        self.path_label.setPlaceholderText("MPLS")
        add2.addWidget(self.path_label)
        bp = QPushButton(tr("Добавить путь"))
        bp.clicked.connect(self._add_path)
        add2.addWidget(bp)
        v.addLayout(add2)

        self.sdwan_table = QTableWidget(0, 9)
        self.sdwan_table.setHorizontalHeaderLabels([
            tr("Политика"), tr("Назначение"), tr("Транспорт"), tr("Шлюз"),
            tr("Потери %"), tr("Задержка мс"), "SLA", "BFD", tr("Активен")])
        self.sdwan_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.sdwan_table.verticalHeader().setVisible(False)
        self.sdwan_table.setEditTriggers(QTableWidget.NoEditTriggers)
        v.addWidget(self.sdwan_table)
        hint = QLabel(tr("Увеличьте потери или задержку пути сверх SLA — трафик перейдёт на следующий путь."))
        hint.setWordWrap(True)
        v.addWidget(hint)
        hint2 = QLabel(tr("BFD следит за соседом: если он недоступен, путь исключается, даже когда локальный порт поднят."))
        hint2.setWordWrap(True)
        v.addWidget(hint2)
        return box

    def _add_policy(self):
        d = self._dev()
        if d is None:
            return
        name = self.pol_name.text().strip()
        match = self.pol_match.text().strip() or "0.0.0.0/0"
        if not name:
            return
        from ..core.addresses import IPv4Network
        try:
            IPv4Network(match, strict=False)
        except ValueError:
            QMessageBox.warning(self, "SD-WAN", tr("Неверный префикс."))
            return
        if not any(p["name"] == name for p in d.sdwan):
            d.sdwan.append({"name": name, "match": match, "paths": []})
        self.window.ctl.engine.emit("device_changed", d)
        self.pol_name.clear()
        self.pol_match.clear()
        self._fill_sdwan()

    def _add_path(self):
        d = self._dev()
        if d is None:
            return
        name = self.path_pol.currentText()
        pol = next((p for p in d.sdwan if p["name"] == name), None)
        if pol is None:
            return
        nh = self.path_nh.text().strip()
        from ..core.addresses import IPv4Address
        try:
            IPv4Address(nh)
        except ValueError:
            QMessageBox.warning(self, "SD-WAN", tr("Неверный IP-адрес."))
            return
        pol["paths"].append({"nexthop": nh, "label": self.path_label.text().strip() or "WAN",
                             "loss": 0.0, "latency": 20.0, "sla_loss": 2.0, "sla_latency": 150.0})
        self.window.ctl.engine.emit("device_changed", d)
        self.path_nh.clear()
        self.path_label.clear()
        self._fill_sdwan()

    def _sdwan_rows(self, d):
        out = []
        for pol in d.sdwan:
            for i, p in enumerate(pol["paths"]):
                out.append((pol, i, p))
        return out

    def _fill_sdwan(self):
        d = self._dev()
        rows = self._sdwan_rows(d) if d is not None else []
        self.path_pol.blockSignals(True)
        cur = self.path_pol.currentText()
        self.path_pol.clear()
        if d is not None:
            self.path_pol.addItems([p["name"] for p in d.sdwan])
        i = self.path_pol.findText(cur)
        if i >= 0:
            self.path_pol.setCurrentIndex(i)
        self.path_pol.blockSignals(False)
        self.sdwan_table.setRowCount(len(rows))
        for r, (pol, idx, p) in enumerate(rows):
            active = d._sdwan_active.get(pol["name"]) == idx if d is not None else False
            self.sdwan_table.setItem(r, 0, QTableWidgetItem(pol["name"]))
            self.sdwan_table.setItem(r, 1, QTableWidgetItem(pol["match"]))
            self.sdwan_table.setItem(r, 2, QTableWidgetItem(p.get("label", "")))
            self.sdwan_table.setItem(r, 3, QTableWidgetItem(str(p["nexthop"])))
            self.sdwan_table.setCellWidget(r, 4, self._metric_spin(p, "loss", 100.0))
            self.sdwan_table.setCellWidget(r, 5, self._metric_spin(p, "latency", 10000.0))
            sla_lat = p.get("sla_latency", 0)
            sla_txt = f"{p.get('sla_loss', 0):.0f}% / " + ("—" if sla_lat >= 1e9 else f"{sla_lat:.0f}ms")
            self.sdwan_table.setItem(r, 6, QTableWidgetItem(sla_txt))
            self.sdwan_table.setCellWidget(r, 7, self._bfd_cell(d, p))
            self.sdwan_table.setItem(r, 8, QTableWidgetItem("★" if active else ""))

    def _bfd_cell(self, d, path):
        cb = QCheckBox()
        nh = str(path["nexthop"])
        on = nh in getattr(d, "bfd", {})
        cb.setChecked(on)
        if on:
            up = d._bfd_up(nh)
            cb.setText("▲" if up else "▼")
            cb.setToolTip(tr("Сосед доступен") if up else tr("Сосед недоступен — путь исключён"))
        cb.toggled.connect(lambda state, dev=d, n=nh: self._toggle_bfd(dev, n, state))
        return cb

    def _toggle_bfd(self, d, nexthop, on):
        if on:
            d.bfd.setdefault(nexthop, {"min_tx": 300, "min_rx": 300, "multiplier": 3})
        else:
            d.bfd.pop(nexthop, None)
        if getattr(d, "bfd_proto", None) is not None:
            d.bfd_proto._arm()                       # start sending control packets if a session was added
        self.window.ctl.engine.emit("device_changed", d)
        self._fill_sdwan()

    def _metric_spin(self, path, key, top):
        sp = QDoubleSpinBox()
        sp.setRange(0.0, top)
        sp.setDecimals(1)
        sp.setValue(float(path.get(key, 0.0)))
        sp.valueChanged.connect(lambda v, p=path, k=key: p.__setitem__(k, float(v)))
        return sp

    # -- SRv6 section --------------------------------------------------------------------------
    def _srv6_box(self) -> QGroupBox:
        box = QGroupBox(tr("SRv6: сегментная маршрутизация по IPv6"))
        v = QVBoxLayout(box)
        locrow = QHBoxLayout()
        locrow.addWidget(QLabel(tr("Локатор:")))
        self.locator = QLineEdit()
        self.locator.setPlaceholderText("2001:db8:a::/48")
        locrow.addWidget(self.locator, 1)
        bl = QPushButton(tr("Задать"))
        bl.clicked.connect(self._set_locator)
        locrow.addWidget(bl)
        self.srv6_stats = QLabel("")
        locrow.addWidget(self.srv6_stats)
        v.addLayout(locrow)

        add = QHBoxLayout()
        add.addWidget(QLabel(tr("Политика:")))
        self.s6_name = QLineEdit()
        self.s6_name.setPlaceholderText("TO_DC")
        add.addWidget(self.s6_name)
        add.addWidget(QLabel(tr("Префикс назначения:")))
        self.s6_dst = QLineEdit()
        self.s6_dst.setPlaceholderText("2001:db8:dead::/64")
        add.addWidget(self.s6_dst, 1)
        add.addWidget(QLabel(tr("Список SID:")))
        self.s6_sids = QLineEdit()
        self.s6_sids.setPlaceholderText("2001:db8:a::2, 2001:db8:a::3")
        add.addWidget(self.s6_sids, 1)
        b = QPushButton(tr("Добавить"))
        b.clicked.connect(self._add_srv6)
        add.addWidget(b)
        v.addLayout(add)

        self.srv6_table = QTableWidget(0, 4)
        self.srv6_table.setHorizontalHeaderLabels([tr("Политика"), tr("Назначение"), tr("Список сегментов (SID)"), ""])
        self.srv6_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.srv6_table.verticalHeader().setVisible(False)
        self.srv6_table.setEditTriggers(QTableWidget.NoEditTriggers)
        v.addWidget(self.srv6_table)
        return box

    def _set_locator(self):
        d = self._dev()
        if d is None:
            return
        text = self.locator.text().strip()
        from ipaddress import IPv6Network
        try:
            d.srv6_locator = IPv6Network(text) if text else None
        except ValueError:
            QMessageBox.warning(self, "SRv6", tr("Неверный префикс."))
            return
        self.window.ctl.engine.emit("device_changed", d)

    def _add_srv6(self):
        d = self._dev()
        if d is None:
            return
        name = self.s6_name.text().strip()
        if not name:
            return
        from ipaddress import IPv6Address, IPv6Network
        from ..core.routing.srv6 import Srv6Policy
        try:
            dst = IPv6Network(self.s6_dst.text().strip())
            sids = [IPv6Address(s.strip()) for s in self.s6_sids.text().replace(";", ",").split(",") if s.strip()]
        except ValueError:
            QMessageBox.warning(self, "SRv6", tr("Неверный адрес или префикс."))
            return
        d.srv6_policies[name] = Srv6Policy(name, dst, sids)
        self.window.ctl.engine.emit("device_changed", d)
        self.s6_name.clear()
        self.s6_dst.clear()
        self.s6_sids.clear()
        self._fill_srv6()

    def _remove_srv6(self, name):
        d = self._dev()
        if d is not None:
            d.srv6_policies.pop(name, None)
            self.window.ctl.engine.emit("device_changed", d)
            self._fill_srv6()

    def _fill_srv6(self):
        d = self._dev()
        self.locator.setText(str(d.srv6_locator) if d is not None and d.srv6_locator is not None else "")
        pols = sorted(d.srv6_policies.values(), key=lambda p: p.name) if d is not None else []
        self.srv6_table.setRowCount(len(pols))
        for r, p in enumerate(pols):
            self.srv6_table.setItem(r, 0, QTableWidgetItem(p.name))
            self.srv6_table.setItem(r, 1, QTableWidgetItem(str(p.dst)))
            self.srv6_table.setItem(r, 2, QTableWidgetItem(" → ".join(str(s) for s in p.sids)))
            btn = QPushButton(tr("Удалить"))
            btn.clicked.connect(lambda _=False, n=p.name: self._remove_srv6(n))
            self.srv6_table.setCellWidget(r, 3, btn)
        self._refresh_stats()

    def _refresh_stats(self):
        d = self._dev()
        st = getattr(d, "srv6_stats", {}) if d is not None else {}
        self.srv6_stats.setText(tr("пакетов: направлено {s}, транзит {e}, извлечено {x}",
                                   s=st.get("steered", 0), e=st.get("endpoint", 0), x=st.get("decap", 0)))

    # -- shared --------------------------------------------------------------------------------
    @property
    def topo(self):
        return self.window.topology

    def shutdown(self):
        self._timer.stop()

    def _tick(self):
        try:
            self._fill_sdwan()
            self._refresh_stats()
        except RuntimeError:
            self._timer.stop()

    def _routers(self):
        return [d for d in self.topo.devices.values() if hasattr(d, "sdwan") and hasattr(d, "srv6_policies")]

    def _dev(self):
        name = self.dev.currentText()
        return next((d for d in self._routers() if d.name == name), None)

    def refresh(self):
        cur = self.dev.currentText()
        self.dev.blockSignals(True)
        self.dev.clear()
        self.dev.addItems([d.name for d in self._routers()])
        if cur:
            i = self.dev.findText(cur)
            if i >= 0:
                self.dev.setCurrentIndex(i)
        self.dev.blockSignals(False)
        self._dev_changed()

    def _dev_changed(self):
        self._fill_sdwan()
        self._fill_srv6()
