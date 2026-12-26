"""Drive the real MainWindow through the 0.11-0.18 features and save screenshots.

    python tools/verify_gui.py <out_dir>

Off-screen with Windows fonts; prints a PASS/FAIL line per feature."""
from __future__ import annotations

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
if sys.platform == "win32":
    os.environ.setdefault("QT_QPA_FONTDIR", "C:/Windows/Fonts")

from PySide6.QtCore import QPointF  # noqa: E402
from PySide6.QtGui import QFont  # noqa: E402
from PySide6.QtWidgets import QApplication  # noqa: E402

OUT = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "build" / "verify"


def pump(app, n=6):
    for _ in range(n):
        app.processEvents()


def main() -> int:
    app = QApplication([])
    app.setStyle("Fusion")
    app.setFont(QFont("Segoe UI", 9))
    from netemu.i18n import set_language
    set_language("en")
    from netemu.gui import theme
    from netemu.gui.main_window import MainWindow
    from netemu.gui.lab_panel import builtin_labs
    from netemu.core.addresses import prefix_to_mask
    theme.apply_theme("light")
    OUT.mkdir(parents=True, exist_ok=True)
    ok = True

    def check(name, cond):
        nonlocal ok
        ok = ok and bool(cond)
        print(f"{'PASS' if cond else 'FAIL'}  {name}")

    w = MainWindow()
    w.resize(1280, 800)
    w.show()
    pump(app)

    # -- Multicast panel: join a group, stream, verify receipt ------------------------------
    sw = w.view.add_device("cisco-2960", QPointF(0, -40))
    src = w.view.add_device("pc", QPointF(-180, -40))
    m = w.view.add_device("pc", QPointF(0, 140))
    other = w.view.add_device("pc", QPointF(180, -40))
    for i, h in enumerate((src, m, other), start=1):
        w.topology.connect(h.nic, sw.get_port(f"Fa0/{i}"))
        h.set_ip(f"10.0.0.{10 + i}", prefix_to_mask(24))
    mp = w.show_multicast()
    mp.host.setCurrentText(m.name)
    mp.group.setText("239.1.1.1")
    mp._join()
    w.topology.engine.run(max_time=1000)
    mp.src.setCurrentText(src.name)
    mp.count.setValue(3)
    mp._send()
    w.topology.engine.run(max_time=5000)
    mp._refresh_tables()
    check("multicast stream reaches the member, snooping blocks the non-member",
          m.mcast_rx.get("239.1.1.1", 0) == 3 and other.mcast_rx.get("239.1.1.1", 0) == 0)
    w.grab().save(str(OUT / "multicast.png"))

    # -- IPv6 multicast via the same panel (MLD) --------------------------------------------
    mp.host.setCurrentText(m.name)
    mp.group.setText("ff0e::1234")
    mp._join()
    w.topology.engine.run(max_time=1500)
    mp.src.setCurrentText(src.name)
    mp._send()
    w.topology.engine.run(max_time=5000)
    check("IPv6 MLD stream reaches the member", m.mcast_rx6.get("ff0e::1234", 0) >= 1)

    # -- QoS panel: policy with a policer, see classes + counters ---------------------------
    r = w.view.add_device("cisco-2911", QPointF(-400, 240))
    a = w.view.add_device("pc", QPointF(-560, 240))
    b = w.view.add_device("pc", QPointF(-240, 240))
    w.topology.connect(a.nic, r.get_port("gi0/0"))
    w.topology.connect(b.nic, r.get_port("gi0/1"))
    cfg = ("enable\nconfigure terminal\ninterface gi0/0\nip address 192.168.1.1 255.255.255.0\nno shutdown\n"
           "interface gi0/1\nip address 192.168.2.1 255.255.255.0\nno shutdown\nexit\n"
           "class-map match-any ICMP\nmatch protocol icmp\nexit\npolicy-map MARK\nclass ICMP\nset dscp ef\nexit\n"
           "class class-default\nexit\nexit\ninterface gi0/0\nservice-policy input MARK\nend")
    s = r.create_cli()
    for line in cfg.splitlines():
        s.execute(line, lambda _x: None)
    a.set_ip("192.168.1.10", prefix_to_mask(24)); a.set_gateway("192.168.1.1")
    b.set_ip("192.168.2.10", prefix_to_mask(24)); b.set_gateway("192.168.2.1")
    job = a.create_cli().execute("ping 192.168.2.10", lambda _x: None)
    if job is not None:
        w.topology.engine.run_until(lambda: job.done)
    qp = w.show_qos()
    qp.refresh()
    qp.dev.setCurrentText(r.name)
    qp._refresh_table()
    matched = [int(qp.table.item(row, 4).text()) for row in range(qp.table.rowCount())
               if qp.table.item(row, 4)]
    check("QoS panel lists classes and counts traffic", qp.table.rowCount() == 2 and sum(matched) > 0)
    w.grab().save(str(OUT / "qos.png"))

    # -- Lab "What next?" guided hint -------------------------------------------------------
    path = next(p for _t, p, _k in builtin_labs() if "39-multicast" in p.name)
    w._saved_snapshot = w._snapshot()
    w.open_builtin_lab(path)
    pump(app)
    w.lab_panel.show_next_step()
    txt = w.lab_panel.step.text()
    check("lab 39 loads and 'What next?' produces a step hint",
          w.topology.lab is not None and ("Step" in txt or "Shag" in txt or "\u0428\u0430\u0433" in txt))
    w.grab().save(str(OUT / "lab_whatnext.png"))

    # -- VXLAN panel over the NX-OS CLI config (round-trip already unit-tested) --------------
    vp = w.show_vxlan()
    check("VXLAN panel opens", vp is not None)

    # -- Lab step-by-step tour dialog -------------------------------------------------------
    tour = w.lab_panel.open_tour()
    check("lab tour pages through objectives",
          tour is not None and bool(tour.steps) and ("Step" in tour.heading.text() or
                                                      "\u0428\u0430\u0433" in tour.heading.text()))
    if tour is not None:
        tour.reject()

    # -- SD-WAN / SRv6 panel (fresh router: opening the lab replaced the topology) ----------
    rr = w.view.add_device("cisco-2911", QPointF(0, 0))
    sp = w.show_sdwan()
    sp.refresh()
    sp.dev.setCurrentText(rr.name)
    sp.pol_name.setText("DC"); sp.pol_match.setText("10.9.9.0/24"); sp._add_policy()
    sp.path_pol.setCurrentText("DC"); sp.path_nh.setText("203.0.113.2"); sp._add_path()
    sp.locator.setText("2001:db8:a::/48"); sp._set_locator()
    sp.s6_name.setText("TO_DC"); sp.s6_dst.setText("2001:db8:dead::/64")
    sp.s6_sids.setText("2001:db8:a::2, 2001:db8:a::3"); sp._add_srv6()
    sp._toggle_bfd(rr, "203.0.113.2", True)
    check("SD-WAN/SRv6 panel adds a policy, a path, an SRv6 SID list and a BFD session",
          len(rr.sdwan) == 1 and rr.sdwan[0]["paths"] and "TO_DC" in rr.srv6_policies
          and sp.sdwan_table.rowCount() == 1 and sp.srv6_table.rowCount() == 1
          and "203.0.113.2" in rr.bfd)
    w.grab().save(str(OUT / "sdwan.png"))

    # -- SD-WAN / SRv6 / BFD native Cisco CLI (new in 0.18) ---------------------------------
    rc = w.view.add_device("cisco-2911", QPointF(220, 0))
    cs = rc.create_cli()
    for line in ("enable\nconfigure terminal\n"
                 "segment-routing srv6 locator 2001:db8:aaaa::1/128\n"
                 "segment-routing srv6 policy TO_DC destination 2001:db8:dead::/64\n"
                 "segment-routing srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3\n"
                 "sdwan policy DC match 10.9.9.0/24\n"
                 "sdwan policy DC path 10.0.12.2 transport MPLS\n"
                 "sdwan policy DC path 10.0.12.2 sla loss 2 latency 150\n"
                 "bfd neighbor 10.0.12.2\nend").splitlines():
        cs.execute(line, lambda _x: None)
    show = []
    cs.execute("show segment-routing srv6", show.append)
    check("Cisco CLI configures SRv6, SD-WAN and BFD",
          "TO_DC" in rc.srv6_policies and any(p["name"] == "DC" for p in rc.sdwan)
          and "10.0.12.2" in rc.bfd and "TO_DC" in "".join(show))

    w.shutdown()
    print(f"\nScreenshots in {OUT}")
    print("OVERALL:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
