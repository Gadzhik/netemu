"""SRv6 (segment routing over IPv6) and SD-WAN policy-based path selection."""
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Interface, IPv6Network

from netemu.core.addresses import IPv4Interface, prefix_to_mask
from netemu.core.devices.router import StaticRoute
from netemu.core.persistence import topology_from_dict, topology_to_dict
from netemu.core.routing.srv6 import Srv6Policy
from netemu.core.stack.ipv6 import Ping6Session, StaticRoute6
from netemu.core.stack.icmp import PingListener
from netemu.core.topology import Topology


def _dev(t, name):
    return next(d for d in t.devices.values() if d.name == name)


def _ping6(t, dev, dst, count=3):
    res = {"ok": 0}

    class L(PingListener):
        def on_reply(self, *a):
            res["ok"] += 1
    job = Ping6Session(dev, IPv6Address(dst), L(), count=count, size=32, timeout=2000.0, interval=200.0).start()
    t.engine.run_until(lambda: job.done)
    return res["ok"]


# ------------------------------------------------------------------- SRv6
def _srv6_topology():
    t = Topology()
    r1, r2, r3 = (t.add_device("cisco-2911", n) for n in ("R1", "R2", "R3"))
    for r in (r1, r2, r3):
        r.ipv6_routing = True
    t.connect(r1.get_port("gi0/0"), r2.get_port("gi0/0"))
    t.connect(r2.get_port("gi0/1"), r3.get_port("gi0/0"))

    def ip6(r, name, addr):
        p = r.get_port(name)
        p.ipv6 = [IPv6Interface(addr)]
        p.set_admin(True)

    ip6(r1, "gi0/0", "2001:db8:12::1/64")
    ip6(r2, "gi0/0", "2001:db8:12::2/64")
    ip6(r2, "gi0/1", "2001:db8:23::2/64")
    ip6(r3, "gi0/0", "2001:db8:23::3/64")
    for r, suffix in ((r1, 1), (r2, 2), (r3, 3)):
        lo = r.add_loopback("lo0")
        lo.ipv6 = [IPv6Interface(f"2001:db8:aaaa::{suffix}/128")]
        lo.set_admin(True)
    dst = r3.add_loopback("lo1")
    dst.ipv6 = [IPv6Interface("2001:db8:dead::9/128")]
    dst.set_admin(True)
    nh12, nh23 = IPv6Address("2001:db8:12::2"), IPv6Address("2001:db8:23::3")
    r1.static_routes6 = [StaticRoute6(IPv6Network(n), nh12) for n in
                         ("2001:db8:aaaa::2/128", "2001:db8:aaaa::3/128", "2001:db8:23::/64", "2001:db8:dead::/64")]
    r2.static_routes6 = [StaticRoute6(IPv6Network(n), nh23) for n in
                         ("2001:db8:aaaa::3/128", "2001:db8:dead::/64")]
    r3.static_routes6 = [StaticRoute6(IPv6Network(n), IPv6Address("2001:db8:23::2")) for n in
                         ("2001:db8:aaaa::1/128", "2001:db8:aaaa::2/128", "2001:db8:12::/64")]
    t.engine.run(max_time=3000)
    return t, r1, r2, r3


def test_srv6_steers_through_the_segment_list():
    t, r1, r2, r3 = _srv6_topology()
    r1.srv6_locator = IPv6Network("2001:db8:aaaa::1/128")
    r1.srv6_policies = {"TO_DC": Srv6Policy("TO_DC", IPv6Network("2001:db8:dead::/64"),
                                            [IPv6Address("2001:db8:aaaa::2"), IPv6Address("2001:db8:aaaa::3")])}
    assert _ping6(t, r1, "2001:db8:dead::9") == 3
    assert r1.srv6_stats.get("steered", 0) == 3       # R1 encapsulated every probe
    assert r2.srv6_stats.get("endpoint", 0) == 3      # R2 advanced the segment list (End)
    assert r3.srv6_stats.get("decap", 0) == 3         # R3 was the last SID and restored the destination


def test_srv6_without_policy_routes_natively():
    t, r1, r2, r3 = _srv6_topology()
    assert _ping6(t, r1, "2001:db8:dead::9") == 3     # still reachable by plain IPv6 routing
    assert not r1.srv6_stats


def test_srv6_persists_round_trip():
    t, r1, r2, r3 = _srv6_topology()
    r1.srv6_locator = IPv6Network("2001:db8:aaaa::1/128")
    r1.srv6_policies = {"P": Srv6Policy("P", IPv6Network("2001:db8:dead::/64"), [IPv6Address("2001:db8:aaaa::3")])}
    t2 = topology_from_dict(topology_to_dict(t), Topology())
    r1b = _dev(t2, "R1")
    assert str(r1b.srv6_locator) == "2001:db8:aaaa::/128" or str(r1b.srv6_locator) == "2001:db8:aaaa::1/128"
    assert "P" in r1b.srv6_policies
    assert [str(s) for s in r1b.srv6_policies["P"].sids] == ["2001:db8:aaaa::3"]
    assert str(r1b.srv6_policies["P"].dst) == "2001:db8:dead::/64"


# ------------------------------------------------------------------- SD-WAN
def _sdwan_topology():
    t = Topology()
    r1, r2, r3 = (t.add_device("cisco-2911", n) for n in ("R1", "R2", "R3"))
    sw = t.add_device("cisco-2960", "SW")
    h = t.add_device("pc", "H")
    t.connect(r1.get_port("gi0/0"), r2.get_port("gi0/0"))
    t.connect(r1.get_port("gi0/1"), r3.get_port("gi0/0"))
    t.connect(r2.get_port("gi0/1"), sw.get_port("fa0/1"))
    t.connect(r3.get_port("gi0/1"), sw.get_port("fa0/2"))
    t.connect(h.nic, sw.get_port("fa0/3"))

    def ip4(r, name, addr):
        p = r.get_port(name)
        p.ip = IPv4Interface(addr)
        p.set_admin(True)

    ip4(r1, "gi0/0", "10.0.12.1/24")
    ip4(r2, "gi0/0", "10.0.12.2/24")
    ip4(r1, "gi0/1", "10.0.13.1/24")
    ip4(r3, "gi0/0", "10.0.13.2/24")
    ip4(r2, "gi0/1", "10.9.9.2/24")
    ip4(r3, "gi0/1", "10.9.9.3/24")
    h.set_ip("10.9.9.9", prefix_to_mask(24))
    h.set_gateway("10.9.9.2")
    r2.static_routes = [StaticRoute(IPv4Network("10.0.13.0/24"), IPv4Address("10.9.9.3"))]
    r3.static_routes = [StaticRoute(IPv4Network("10.0.12.0/24"), IPv4Address("10.9.9.2"))]
    r1.sdwan = [{"name": "DC", "match": "10.9.9.0/24", "paths": [
        {"nexthop": "10.0.12.2", "label": "MPLS", "loss": 0.0, "latency": 20.0, "sla_loss": 2.0, "sla_latency": 150.0},
        {"nexthop": "10.0.13.2", "label": "Internet", "loss": 0.0, "latency": 40.0, "sla_loss": 2.0,
         "sla_latency": 150.0}]}]
    t.engine.run(max_time=3000)
    return t, r1, r2, r3


def test_sdwan_picks_the_primary_and_fails_over_on_sla_breach():
    t, r1, r2, r3 = _sdwan_topology()
    dst = IPv4Address("10.9.9.9")
    port, nh = r1.route_lookup(dst)
    assert nh == IPv4Address("10.0.12.2")             # primary (MPLS) meets its SLA
    assert r1._sdwan_active["DC"] == 0
    r1.sdwan[0]["paths"][0]["loss"] = 10.0            # primary loss now exceeds the 2% SLA
    port, nh = r1.route_lookup(dst)
    assert nh == IPv4Address("10.0.13.2")             # failed over to the backup (Internet)
    assert r1._sdwan_active["DC"] == 1


def test_sdwan_datapath_reaches_the_destination():
    t, r1, r2, r3 = _sdwan_topology()
    res = {"ok": 0}
    from netemu.core.cli.base import make_ping

    class L(PingListener):
        def on_reply(self, *a):
            res["ok"] += 1
    job = make_ping(r1, "10.9.9.9", L(), count=3, size=32, timeout=2000.0, interval=200.0).start()
    t.engine.run_until(lambda: job.done)
    assert res["ok"] == 3


def test_sdwan_persists_round_trip():
    t, r1, r2, r3 = _sdwan_topology()
    t2 = topology_from_dict(topology_to_dict(t), Topology())
    r1b = _dev(t2, "R1")
    assert len(r1b.sdwan) == 1 and r1b.sdwan[0]["name"] == "DC"
    assert r1b.sdwan[0]["match"] == "10.9.9.0/24"
    assert [p["nexthop"] for p in r1b.sdwan[0]["paths"]] == ["10.0.12.2", "10.0.13.2"]
    assert r1b.route_lookup(IPv4Address("10.9.9.9"))[1] == IPv4Address("10.0.12.2")
