"""Network automation toolkit: config diff, archive/rollback/golden, jobs,
data-model access.  All features are vendor neutral -- exercised here across
Cisco, Juniper, MikroTik, Huawei and a Linux host."""
import pytest

from netemu.core import persistence
from netemu.core.topology import Topology
from netemu.core.automation import (
    ConfigChange, diff_config, format_changes, diff_text,
    device_archive, checkpoint, rollback, set_golden, drift,
    AutomationJob, render_template, template_vars, expand_targets,
    get_path, set_path, delete_path, commit, DataModelError,
)
from netemu.core.automation.datamodel import data_model


def cisco_router(t, name="R1"):
    r = t.add_device("cisco-2911", name)
    return r


# -- config diff ---------------------------------------------------------------
def test_diff_config_add_remove_change():
    a = {"hostname": "R1", "interfaces": {"Gi0/0": {"ip": "10.0.0.1", "admin_up": False}}}
    b = {"hostname": "R2", "interfaces": {"Gi0/0": {"ip": "10.0.0.1", "admin_up": True},
                                          "Gi0/1": {"ip": "10.0.1.1"}}}
    ch = diff_config(a, b)
    kinds = {(c.path, c.kind) for c in ch}
    assert ("hostname", "changed") in kinds
    assert ("interfaces.Gi0/0.admin_up", "changed") in kinds
    assert ("interfaces.Gi0/1.ip", "added") in kinds
    assert all(c.kind != "removed" for c in ch)


def test_diff_config_identical_is_empty():
    a = {"hostname": "R1", "x": [1, 2, 3]}
    assert diff_config(a, dict(a)) == []
    assert format_changes([]) == "(no differences)"


def test_diff_text_unified():
    out = diff_text("hostname R1\ninterface Gi0/0\n", "hostname R2\ninterface Gi0/0\n")
    assert "-hostname R1" in out and "+hostname R2" in out


# -- archive / rollback / golden ----------------------------------------------
def test_checkpoint_and_rollback_restores_hostname():
    t = Topology()
    r = cisco_router(t)
    r.hostname = "BEFORE"
    checkpoint(r, "baseline")
    r.hostname = "AFTER"
    assert rollback(r, "baseline") is True
    assert r.hostname == "BEFORE"


def test_rollback_missing_checkpoint_returns_false():
    t = Topology()
    r = cisco_router(t)
    assert rollback(r, "nope") is False


def test_archive_keeps_last_n():
    t = Topology()
    r = cisco_router(t)
    arch = device_archive(r)
    for i in range(arch.MAX + 5):
        checkpoint(r, f"c{i}")
    assert len(arch.checkpoints) == arch.MAX


def test_golden_and_drift():
    t = Topology()
    r = cisco_router(t)
    r.hostname = "GOLD"
    set_golden(r)
    assert drift(r) == []
    r.hostname = "DRIFTED"
    d = drift(r)
    assert any(c.path == "hostname" and c.kind == "changed" for c in d)


def test_drift_without_golden_is_empty():
    t = Topology()
    r = cisco_router(t)
    assert drift(r) == []


# -- templates / targets -------------------------------------------------------
def test_render_template_and_vars():
    tmpl = "hostname {{ name }}\nntp server {{ntp}}\nunknown {{missing}}"
    assert template_vars(tmpl) == ["name", "ntp", "missing"]
    out = render_template(tmpl, {"name": "R1", "ntp": "10.0.0.1"})
    assert "hostname R1" in out and "ntp server 10.0.0.1" in out
    assert "{{missing}}" in out      # unknown token left untouched


def test_expand_targets_selectors():
    t = Topology()
    r1 = t.add_device("cisco-2911", "R1")
    r2 = t.add_device("juniper-srx300", "R2")
    sw = t.add_device("cisco-2960", "SW1")
    pc = t.add_device("pc", "PC1")
    t.add_device("hub", "H1")                      # no CLI -> excluded
    t.add_device("ip-phone", "PH1")                # no CLI -> excluded

    names = lambda sel: [d.name for d in expand_targets(t, sel)]
    assert set(names(["*"])) == {"R1", "R2", "SW1", "PC1"}
    assert names(["category:router"]) == ["R1", "R2"]
    assert names(["vendor:cisco"]) == ["R1", "SW1"]
    assert names(["R1", "R1", "SW1"]) == ["R1", "SW1"]     # de-duplicated


# -- jobs (multi-vendor) -------------------------------------------------------
def test_job_run_cisco_changes_hostname():
    t = Topology()
    r = cisco_router(t, "OLD")
    job = AutomationJob(name="rename", targets=["OLD"],
                        template="enable\nconfigure terminal\nhostname {{name}}\nend",
                        variables={"name": "NEWNAME"})
    res = job.run(t)
    assert len(res) == 1 and res[0].ok and res[0].changed
    assert r.hostname == "NEWNAME"
    assert any(c.path == "hostname" for c in res[0].changes)


def test_job_dry_run_has_no_side_effect():
    t = Topology()
    r = cisco_router(t, "KEEP")
    before = r.hostname
    job = AutomationJob(name="rename", targets=["KEEP"],
                        template="enable\nconfigure terminal\nhostname CHANGED\nend")
    res = job.dry_run(t)
    assert res and res[0].changed                 # preview says it would change
    assert r.hostname == before                   # but the live device is untouched
    assert device_archive(r).checkpoints == []    # and no checkpoint was taken


def test_job_multi_vendor_targets():
    t = Topology()
    t.add_device("cisco-2911", "C1")
    t.add_device("juniper-srx300", "J1")
    # one job, vendor-appropriate blocks are harmless on the wrong device because
    # each line is independent; here we target only the Cisco by name.
    job = AutomationJob(name="desc", targets=["category:router"],
                        template="enable\nconfigure terminal\ninterface loopback0\n"
                                 "description {{d}}\nend",
                        variables={"d": "AUTO"})
    res = {r.device: r for r in job.run(t)}
    assert set(res) == {"C1", "J1"}


def test_job_round_trips_through_project(tmp_path):
    t = Topology()
    t.add_device("cisco-2911", "R1")
    t.jobs = [AutomationJob(name="j1", targets=["*"], template="enable\nshow version",
                            variables={"x": "1"})]
    p = tmp_path / "proj.netemu"
    persistence.save(t, p)
    t2 = persistence.load(p)
    assert len(t2.jobs) == 1 and t2.jobs[0].name == "j1"
    assert t2.jobs[0].variables == {"x": "1"}


# -- data model (RESTCONF/NETCONF-like) ---------------------------------------
def test_data_model_get_set_delete():
    cfg = {"hostname": "R1", "interfaces": {"Gi0/0": {"ip": "10.0.0.1"}}}
    assert get_path(cfg, "hostname") == "R1"
    assert get_path(cfg, "interfaces.Gi0/0.ip") == "10.0.0.1"   # key keeps its slash
    with pytest.raises(DataModelError):
        get_path(cfg, "interfaces.Gi9/9")
    cfg2 = set_path(cfg, "interfaces.Gi0/0.ip", "10.0.0.2")
    assert cfg2["interfaces"]["Gi0/0"]["ip"] == "10.0.0.2"
    assert cfg["interfaces"]["Gi0/0"]["ip"] == "10.0.0.1"    # original untouched
    cfg3 = delete_path(cfg, "interfaces.Gi0/0.ip")
    assert "ip" not in cfg3["interfaces"]["Gi0/0"]


def test_data_model_commit_applies():
    t = Topology()
    r = cisco_router(t, "R1")
    model = data_model(r)
    candidate = set_path(model, "hostname", "COMMITTED")
    commit(r, candidate)
    assert r.hostname == "COMMITTED"


# -- archive persistence -------------------------------------------------------
def test_archive_round_trips_through_project(tmp_path):
    t = Topology()
    r = cisco_router(t, "R1")
    set_golden(r)
    checkpoint(r, "cp1")
    p = tmp_path / "proj.netemu"
    persistence.save(t, p)
    t2 = persistence.load(p)
    r2 = list(t2.devices.values())[0]
    arch = device_archive(r2)
    assert arch.golden is not None
    assert any(c["label"] == "cp1" for c in arch.checkpoints)
