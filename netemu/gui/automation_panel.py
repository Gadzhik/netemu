"""Automation panel: Tools -> Automation.

Three tabs, all vendor neutral (they work on any device that has a CLI):
- Configuration: checkpoints, rollback, golden config and drift, config diff.
- Jobs: push a templated set of CLI lines to many devices, with a dry-run.
- Data model: a RESTCONF/NETCONF-like view -- GET a value, edit and commit.
"""
from __future__ import annotations

import json

from PySide6.QtWidgets import (QComboBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
                               QListWidget, QPlainTextEdit, QPushButton, QTableWidget,
                               QTableWidgetItem, QTabWidget, QVBoxLayout, QWidget)

from ..core import automation as au
from ..core.automation import archive as arch
from ..i18n import tr


def _cli_devices(topo):
    out = []
    for d in topo.devices.values():
        try:
            if d.create_cli() is not None:
                out.append(d)
        except Exception:
            pass
    return out


class AutomationPanel(QWidget):
    def __init__(self, window):
        super().__init__()
        self.window = window
        lay = QVBoxLayout(self)
        self.tabs = QTabWidget()
        lay.addWidget(self.tabs)
        self.tabs.addTab(self._build_config_tab(), tr("Конфигурация"))
        self.tabs.addTab(self._build_jobs_tab(), tr("Задания"))
        self.tabs.addTab(self._build_model_tab(), tr("Модель данных"))
        self.refresh()

    # ------------------------------------------------------------------ common
    @property
    def topo(self):
        return self.window.topology

    def _device_combo(self) -> QComboBox:
        c = QComboBox()
        c.setMinimumWidth(160)
        return c

    def _fill_devices(self, combo: QComboBox):
        cur = combo.currentText()
        combo.blockSignals(True)
        combo.clear()
        combo.addItems([d.name for d in _cli_devices(self.topo)])
        if cur:
            i = combo.findText(cur)
            if i >= 0:
                combo.setCurrentIndex(i)
        combo.blockSignals(False)

    def refresh(self):
        for c in (self.cfg_dev, self.job_targets_help_dev, self.model_dev):
            if c is not None:
                self._fill_devices(c)
        self._load_job_names()
        self._refresh_checkpoints()

    def shutdown(self):
        pass

    def _device(self, combo: QComboBox):
        return self.topo.find(combo.currentText())

    # --------------------------------------------------------------- config tab
    def _build_config_tab(self) -> QWidget:
        w = QWidget()
        v = QVBoxLayout(w)
        row = QHBoxLayout()
        row.addWidget(QLabel(tr("Устройство:")))
        self.cfg_dev = self._device_combo()
        self.cfg_dev.currentTextChanged.connect(self._refresh_checkpoints)
        row.addWidget(self.cfg_dev)
        row.addStretch(1)
        v.addLayout(row)

        btns = QHBoxLayout()
        b_snap = QPushButton(tr("Сделать чекпойнт"))
        b_snap.clicked.connect(self._snapshot)
        b_roll = QPushButton(tr("Откатить к выбранному"))
        b_roll.clicked.connect(self._rollback)
        b_gold = QPushButton(tr("Задать как эталон"))
        b_gold.clicked.connect(self._set_golden)
        for b in (b_snap, b_roll, b_gold):
            btns.addWidget(b)
        btns.addStretch(1)
        v.addLayout(btns)

        mid = QHBoxLayout()
        self.cfg_list = QListWidget()
        self.cfg_list.setMaximumWidth(260)
        mid.addWidget(self.cfg_list, 1)

        right = QVBoxLayout()
        drow = QHBoxLayout()
        drow.addWidget(QLabel(tr("Сравнить running с:")))
        self.cfg_ref = QComboBox()
        self.cfg_ref.addItem(tr("startup-config"), "startup")
        self.cfg_ref.addItem(tr("эталоном (golden)"), "golden")
        self.cfg_ref.addItem(tr("последним чекпойнтом"), "checkpoint")
        self.cfg_ref.currentIndexChanged.connect(self._show_diff)
        drow.addWidget(self.cfg_ref)
        b_diff = QPushButton(tr("Показать различия"))
        b_diff.clicked.connect(self._show_diff)
        b_drift = QPushButton(tr("Проверить дрейф от эталона"))
        b_drift.clicked.connect(self._show_drift)
        drow.addWidget(b_diff)
        drow.addWidget(b_drift)
        drow.addStretch(1)
        right.addLayout(drow)
        self.cfg_diff = QPlainTextEdit()
        self.cfg_diff.setReadOnly(True)
        right.addWidget(self.cfg_diff, 1)
        mid.addLayout(right, 2)
        v.addLayout(mid, 1)
        self.cfg_status = QLabel()
        self.cfg_status.setWordWrap(True)
        v.addWidget(self.cfg_status)
        return w

    def _refresh_checkpoints(self):
        self.cfg_list.clear()
        dev = self._device(self.cfg_dev)
        if dev is None:
            return
        a = arch.device_archive(dev)
        for i, e in enumerate(a.checkpoints):
            self.cfg_list.addItem(f"[{i}] {e['label']}  ({e['time']})")
        if a.golden is not None:
            self.cfg_status.setText(tr("Эталон задан."))
        else:
            self.cfg_status.setText(tr("Эталон не задан."))

    def _snapshot(self):
        dev = self._device(self.cfg_dev)
        if dev is None:
            return
        entry = arch.checkpoint(dev)
        self._refresh_checkpoints()
        self.cfg_status.setText(tr("Сохранён чекпойнт «{l}».", l=entry["label"]))

    def _rollback(self):
        dev = self._device(self.cfg_dev)
        if dev is None:
            return
        idx = self.cfg_list.currentRow()
        if idx < 0:
            self.cfg_status.setText(tr("Выберите чекпойнт в списке."))
            return
        if arch.rollback(dev, idx):
            self.window.ctl.engine.emit("device_changed", dev)
            self.cfg_status.setText(tr("Конфигурация восстановлена из чекпойнта [{i}].", i=idx))
            self._show_diff()

    def _set_golden(self):
        dev = self._device(self.cfg_dev)
        if dev is None:
            return
        arch.set_golden(dev)
        self._refresh_checkpoints()
        self.cfg_status.setText(tr("Текущая конфигурация помечена как эталон."))

    def _render_changes(self, changes):
        self.cfg_diff.clear()
        if not changes:
            self.cfg_diff.setPlainText(tr("(различий нет)"))
            return
        for c in changes:
            self.cfg_diff.appendPlainText(c.describe())

    def _show_diff(self):
        dev = self._device(self.cfg_dev)
        if dev is None:
            return
        against = self.cfg_ref.currentData()
        a = arch.device_archive(dev)
        ref = {"startup": dev.startup_config, "golden": a.golden,
               "checkpoint": a.latest()}.get(against)
        if ref is None:
            self.cfg_diff.setPlainText(tr("Нет сохранённой конфигурации для сравнения."))
            return
        self._render_changes(au.diff_config(ref, dev.to_config()))

    def _show_drift(self):
        dev = self._device(self.cfg_dev)
        if dev is None:
            return
        a = arch.device_archive(dev)
        if a.golden is None:
            self.cfg_diff.setPlainText(tr("Эталон не задан — нечего сравнивать."))
            return
        changes = au.drift(dev)
        if not changes:
            self.cfg_diff.setPlainText(tr("Дрейфа нет: running совпадает с эталоном."))
        else:
            self._render_changes(changes)

    # ----------------------------------------------------------------- jobs tab
    def _build_jobs_tab(self) -> QWidget:
        w = QWidget()
        v = QVBoxLayout(w)
        top = QHBoxLayout()
        top.addWidget(QLabel(tr("Задание:")))
        self.job_combo = QComboBox()
        self.job_combo.setEditable(True)
        self.job_combo.setMinimumWidth(160)
        self.job_combo.currentIndexChanged.connect(self._load_job)
        top.addWidget(self.job_combo)
        b_save = QPushButton(tr("Сохранить задание"))
        b_save.clicked.connect(self._save_job)
        top.addWidget(b_save)
        top.addStretch(1)
        v.addLayout(top)

        trow = QHBoxLayout()
        trow.addWidget(QLabel(tr("Цели:")))
        self.job_targets = QLineEdit()
        self.job_targets.setPlaceholderText(tr("R1, SW1  или  category:router  или  vendor:cisco  или  *"))
        trow.addWidget(self.job_targets, 1)
        v.addLayout(trow)
        # a helper combo so students can see valid device names (not a target input)
        self.job_targets_help_dev = None

        v.addWidget(QLabel(tr("Шаблон команд (переменные в виде {{имя}}):")))
        self.job_template = QPlainTextEdit()
        self.job_template.setPlaceholderText("enable\nconfigure terminal\nntp server {{ntp}}\nend")
        v.addWidget(self.job_template, 1)

        v.addWidget(QLabel(tr("Переменные:")))
        self.job_vars = QTableWidget(0, 2)
        self.job_vars.setHorizontalHeaderLabels([tr("Имя"), tr("Значение")])
        self.job_vars.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.job_vars.setMaximumHeight(120)
        v.addWidget(self.job_vars)
        vb = QHBoxLayout()
        b_addv = QPushButton(tr("+ переменная"))
        b_addv.clicked.connect(lambda: self.job_vars.insertRow(self.job_vars.rowCount()))
        b_syncv = QPushButton(tr("Взять из шаблона"))
        b_syncv.clicked.connect(self._sync_vars)
        vb.addWidget(b_addv)
        vb.addWidget(b_syncv)
        vb.addStretch(1)
        v.addLayout(vb)

        run = QHBoxLayout()
        b_dry = QPushButton(tr("Dry-run (предпросмотр)"))
        b_dry.clicked.connect(lambda: self._run_job(dry=True))
        b_apply = QPushButton(tr("Применить"))
        b_apply.clicked.connect(lambda: self._run_job(dry=False))
        run.addWidget(b_dry)
        run.addWidget(b_apply)
        run.addStretch(1)
        v.addLayout(run)
        self.job_out = QPlainTextEdit()
        self.job_out.setReadOnly(True)
        v.addWidget(self.job_out, 1)
        return w

    def _current_job(self) -> "au.AutomationJob":
        variables = {}
        for r in range(self.job_vars.rowCount()):
            k = self.job_vars.item(r, 0)
            val = self.job_vars.item(r, 1)
            if k and k.text().strip():
                variables[k.text().strip()] = val.text() if val else ""
        targets = [t.strip() for t in self.job_targets.text().split(",") if t.strip()]
        return au.AutomationJob(name=self.job_combo.currentText().strip() or "job",
                                template=self.job_template.toPlainText(),
                                variables=variables, targets=targets)

    def _sync_vars(self):
        names = au.template_vars(self.job_template.toPlainText())
        have = {self.job_vars.item(r, 0).text().strip()
                for r in range(self.job_vars.rowCount()) if self.job_vars.item(r, 0)}
        for name in names:
            if name not in have:
                r = self.job_vars.rowCount()
                self.job_vars.insertRow(r)
                self.job_vars.setItem(r, 0, QTableWidgetItem(name))
                self.job_vars.setItem(r, 1, QTableWidgetItem(""))

    def _load_job_names(self):
        if not hasattr(self, "job_combo"):
            return
        cur = self.job_combo.currentText()
        self.job_combo.blockSignals(True)
        self.job_combo.clear()
        self.job_combo.addItems([j.name for j in getattr(self.topo, "jobs", [])])
        self.job_combo.setEditText(cur)
        self.job_combo.blockSignals(False)

    def _load_job(self):
        name = self.job_combo.currentText().strip()
        job = next((j for j in getattr(self.topo, "jobs", []) if j.name == name), None)
        if job is None:
            return
        self.job_targets.setText(", ".join(job.targets))
        self.job_template.setPlainText(job.template)
        self.job_vars.setRowCount(0)
        for k, val in job.variables.items():
            r = self.job_vars.rowCount()
            self.job_vars.insertRow(r)
            self.job_vars.setItem(r, 0, QTableWidgetItem(str(k)))
            self.job_vars.setItem(r, 1, QTableWidgetItem(str(val)))

    def _save_job(self):
        job = self._current_job()
        jobs = getattr(self.topo, "jobs", None)
        if jobs is None:
            jobs = self.topo.jobs = []
        for i, j in enumerate(jobs):
            if j.name == job.name:
                jobs[i] = job
                break
        else:
            jobs.append(job)
        self._load_job_names()
        self.job_out.setPlainText(tr("Задание «{n}» сохранено в проекте.", n=job.name))

    def _run_job(self, dry: bool):
        job = self._current_job()
        if not job.targets:
            self.job_out.setPlainText(tr("Укажите хотя бы одну цель."))
            return
        results = job.dry_run(self.topo) if dry else job.run(self.topo)
        if not dry:
            for r in results:
                d = self.topo.find(r.device)
                if d is not None:
                    self.window.ctl.engine.emit("device_changed", d)
        lines = [tr("— Предпросмотр (ничего не изменено) —") if dry else tr("— Применено —")]
        for r in results:
            mark = "✗" if r.error else ("~" if r.changed else "=")
            lines.append(f"{mark} {r.summary()}")
            for c in r.changes:
                lines.append("      " + c.describe())
        if not results:
            lines.append(tr("Нет подходящих устройств по заданным целям."))
        self.job_out.setPlainText("\n".join(lines))
        self._fill_devices(self.cfg_dev)
        self._fill_devices(self.model_dev)
        self._refresh_checkpoints()

    # ----------------------------------------------------------- data-model tab
    def _build_model_tab(self) -> QWidget:
        w = QWidget()
        v = QVBoxLayout(w)
        row = QHBoxLayout()
        row.addWidget(QLabel(tr("Устройство:")))
        self.model_dev = self._device_combo()
        self.model_dev.currentTextChanged.connect(self._show_model)
        row.addWidget(self.model_dev)
        b_ref = QPushButton(tr("Обновить"))
        b_ref.clicked.connect(self._show_model)
        row.addWidget(b_ref)
        row.addStretch(1)
        v.addLayout(row)
        self.model_view = QPlainTextEdit()
        self.model_view.setReadOnly(True)
        v.addWidget(self.model_view, 1)

        prow = QHBoxLayout()
        prow.addWidget(QLabel(tr("Путь:")))
        self.model_path = QLineEdit()
        self.model_path.setPlaceholderText("interfaces.Gi0/0.ip")
        prow.addWidget(self.model_path, 2)
        prow.addWidget(QLabel(tr("Значение:")))
        self.model_value = QLineEdit()
        prow.addWidget(self.model_value, 2)
        v.addLayout(prow)
        brow = QHBoxLayout()
        b_get = QPushButton(tr("GET"))
        b_get.clicked.connect(self._model_get)
        b_set = QPushButton(tr("SET + commit"))
        b_set.clicked.connect(self._model_set)
        brow.addWidget(b_get)
        brow.addWidget(b_set)
        brow.addStretch(1)
        v.addLayout(brow)
        self.model_out = QLabel()
        self.model_out.setWordWrap(True)
        v.addWidget(self.model_out)
        return w

    def _show_model(self):
        dev = self._device(self.model_dev)
        if dev is None:
            self.model_view.clear()
            return
        self.model_view.setPlainText(json.dumps(au.data_model(dev), indent=2, ensure_ascii=False))

    def _model_get(self):
        dev = self._device(self.model_dev)
        if dev is None:
            return
        try:
            val = au.get_path(au.data_model(dev), self.model_path.text().strip())
        except au.DataModelError as exc:
            self.model_out.setText("⚠ " + str(exc))
            return
        self.model_value.setText(val if isinstance(val, str) else json.dumps(val, ensure_ascii=False))
        self.model_out.setText(tr("GET {p} → {v}", p=self.model_path.text().strip(),
                                   v=json.dumps(val, ensure_ascii=False)))

    def _model_set(self):
        dev = self._device(self.model_dev)
        if dev is None:
            return
        path = self.model_path.text().strip()
        raw = self.model_value.text()
        try:
            value = json.loads(raw)
        except ValueError:
            value = raw
        try:
            candidate = au.set_path(au.data_model(dev), path, value)
            au.commit(dev, candidate)
        except au.DataModelError as exc:
            self.model_out.setText("⚠ " + str(exc))
            return
        self.window.ctl.engine.emit("device_changed", dev)
        self._fill_devices(self.model_dev)
        i = self.model_dev.findText(dev.name)        # a hostname edit renames the device
        if i >= 0:
            self.model_dev.setCurrentIndex(i)
        self._show_model()
        self.model_out.setText(tr("Применено: {p} = {v}", p=path, v=json.dumps(value, ensure_ascii=False)))
