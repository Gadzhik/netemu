"""Observability: flow analytics (NetFlow), interface telemetry, connectivity doctor."""
from netemu.core.topology import Topology
from netemu.core.addresses import prefix_to_mask
from netemu.core import observability as obs


def two_pcs():
    """PC1 -- SW1 -- PC2 in 10.0.0.0/24."""
    t = Topology()
    sw = t.add_device("cisco-2960", "SW1")
    a = t.add_device("pc", "PC1")
    b = t.add_device("pc", "PC2")
    t.connect(a.nic, sw.get_port("Fa0/1"))
    t.connect(b.nic, sw.get_port("Fa0/2"))
    a.set_ip("10.0.0.1", prefix_to_mask(24))
    b.set_ip("10.0.0.2", prefix_to_mask(24))
    return t, a, b


def _ping(dev, target):
    s = dev.create_cli()
    out = []
    job = s.execute(f"ping {target}", out.append)
    if job is not None:
        dev.engine.run_until(lambda: job.done)
    return "".join(out)


def test_flow_collector_records_a_ping():
    t, a, b = two_pcs()
    c = obs.collector(t)
    c.start()
    _ping(a, "10.0.0.2")
    recs = c.records()
    assert recs, "the ping should produce at least one flow"
    assert any(f.src == "10.0.0.1" and f.dst == "10.0.0.2" and f.proto == "ICMP" for f in recs)
    assert all(f.packets > 0 and f.bytes > 0 for f in recs)


def test_flow_collector_is_opt_in():
    t, a, b = two_pcs()
    c = obs.collector(t)                 # not started
    _ping(a, "10.0.0.2")
    assert c.records() == []
    c.start()
    c.clear()
    _ping(a, "10.0.0.2")
    assert c.records() != []


def test_top_talkers_and_by_host():
    t, a, b = two_pcs()
    c = obs.collector(t)
    c.start()
    _ping(a, "10.0.0.2")
    top = c.top_talkers(5)
    assert top and top[0].bytes == max(f.bytes for f in c.records())
    hosts = c.by_host()
    assert hosts.get("10.0.0.1", 0) > 0


def test_interface_stats_counts_frames():
    t, a, b = two_pcs()
    _ping(a, "10.0.0.2")
    stats = obs.interface_stats(t)
    assert any(s.device == "PC1" and s.tx_frames > 0 for s in stats)
    assert any(s.device == "SW1" for s in stats)


def test_connectivity_report_reachable():
    t, a, b = two_pcs()
    ok, msgs = obs.connectivity_report(t, "PC1", "10.0.0.2")
    assert ok and msgs == []


def test_connectivity_report_unreachable_explains():
    t, a, b = two_pcs()
    b.nic.set_admin(False)               # break the far end
    t.engine.run(max_time=2000)
    ok, msgs = obs.connectivity_report(t, "PC1", "10.0.0.2")
    assert not ok and msgs           # a non-empty explanation


def test_connectivity_report_unknown_device():
    t, a, b = two_pcs()
    ok, msgs = obs.connectivity_report(t, "NOPE", "10.0.0.2")
    assert not ok and msgs
