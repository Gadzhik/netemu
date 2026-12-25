"""IPv6 multicast: MLD membership, MLD snooping and PIM6-style routing."""
from ipaddress import IPv6Address, IPv6Interface

from netemu.core.stack.ipv6 import mcast_mac
from netemu.core.topology import Topology

GROUP = "ff0e::1234"


def one_lan6():
    t = Topology()
    sw = t.add_device("cisco-2960")
    src = t.add_device("pc")
    m1 = t.add_device("pc")
    other = t.add_device("pc")
    for i, h in enumerate((src, m1, other), start=1):
        t.connect(h.nic, sw.get_port(f"fa0/{i}"))
        h.set_ipv6(f"2001:db8::{i}/64")
    t.engine.run(max_time=2000)              # let link-local / DAD settle
    return t, sw, src, m1, other


def settle(t, ms=5000):
    t.engine.run(max_time=ms)


def test_mld_snooping_delivers_only_to_members():
    t, sw, src, m1, other = one_lan6()
    m1.join_group6(GROUP)
    settle(t)
    assert (1, mcast_mac(IPv6Address(GROUP))) in sw.mcast_snoop
    src.send_multicast6(GROUP, count=3, interval_ms=1000)
    settle(t)
    assert m1.mcast_rx6.get(GROUP, 0) == 3
    assert other.mcast_rx6.get(GROUP, 0) == 0        # MLD snooping kept the non-member clear


def test_mld_leave_stops_delivery():
    t, sw, src, m1, other = one_lan6()
    m1.join_group6(GROUP)
    settle(t)
    m1.leave_group6(GROUP)
    settle(t)
    src.send_multicast6(GROUP, count=2, interval_ms=1000)
    settle(t)
    assert m1.mcast_rx6.get(GROUP, 0) == 0


def two_segments6():
    t = Topology()
    r = t.add_device("cisco-2911")
    sw1, sw2 = t.add_device("cisco-2960"), t.add_device("cisco-2960")
    src, member = t.add_device("pc"), t.add_device("pc")
    r1, r2 = list(r.ports.values())[:2]
    t.connect(src.nic, sw1.get_port("fa0/1"))
    t.connect(sw1.get_port("gi0/1"), r1)
    t.connect(member.nic, sw2.get_port("fa0/1"))
    t.connect(sw2.get_port("gi0/1"), r2)
    r.ipv6_routing = True
    for p, net in ((r1, "2001:db8:1::1/64"), (r2, "2001:db8:2::1/64")):
        p.ipv6 = [IPv6Interface(net)]
        p.ipv6_enabled = True
        p.set_admin(True)
    src.set_ipv6("2001:db8:1::10/64")
    member.set_ipv6("2001:db8:2::10/64")
    t.engine.run(max_time=3000)
    return t, r, src, member


def test_pim6_routes_between_segments():
    t, r, src, member = two_segments6()
    r.mcast_routing6 = True
    member.join_group6(GROUP)
    settle(t)
    assert IPv6Address(GROUP) in r.mroute6 and r.mroute6[IPv6Address(GROUP)]
    src.send_multicast6(GROUP, count=3, interval_ms=1000)
    settle(t)
    assert member.mcast_rx6.get(GROUP, 0) == 3


def test_no_routing_stays_local6():
    t, r, src, member = two_segments6()
    member.join_group6(GROUP)
    settle(t)
    src.send_multicast6(GROUP, count=2, interval_ms=1000)
    settle(t)
    assert member.mcast_rx6.get(GROUP, 0) == 0


def test_mld_membership_and_routing_round_trip():
    from netemu.core.persistence import topology_from_dict, topology_to_dict
    t = Topology()
    r = t.add_device("cisco-2911")
    pc = t.add_device("pc")
    pc.join_group6(GROUP)
    r.mcast_routing6 = True
    t2 = topology_from_dict(topology_to_dict(t), Topology())
    pc2 = next(d for d in t2.devices.values() if d.category == "pc")
    r2 = next(d for d in t2.devices.values() if d.category == "router")
    assert IPv6Address(GROUP) in pc2.mcast_groups6
    assert r2.mcast_routing6 is True


def test_ipv6_multicast_routing_cli():
    t = Topology()
    r = t.add_device("cisco-2911")
    s = r.create_cli()
    for c in ("enable", "configure terminal", "ipv6 multicast-routing", "end"):
        s.execute(c, lambda _x: None)
    assert r.mcast_routing6 is True
    out = []
    s.execute("show running-config", out.append)
    assert "ipv6 multicast-routing" in "".join(out)
