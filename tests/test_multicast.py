"""IGMP multicast: group membership, IGMP snooping and PIM-style forwarding."""
from netemu.core.addresses import make_interface, multicast_mac, IPv4Address
from netemu.core.topology import Topology

GROUP = "239.1.1.1"


def one_lan():
    """src - SW - {m1, m2, other} all on one subnet."""
    t = Topology()
    sw = t.add_device("cisco-2960")
    src = t.add_device("pc")
    m1 = t.add_device("pc")
    m2 = t.add_device("pc")
    other = t.add_device("pc")
    for i, h in enumerate((src, m1, m2, other), start=1):
        t.connect(h.nic, sw.get_port(f"fa0/{i}"))
        h.set_ip(f"10.0.0.{10 + i}", "255.255.255.0")
    return t, sw, src, m1, m2, other


def settle(t, ms=5000):
    t.engine.run(max_time=ms)


def test_multicast_mac_mapping():
    assert multicast_mac(IPv4Address("224.0.0.1")).value == 0x01005E000001
    assert multicast_mac(IPv4Address("239.1.1.1")).value == 0x01005E010101


def test_snooping_delivers_only_to_members():
    t, sw, src, m1, m2, other = one_lan()
    m1.join_group(GROUP)
    m2.join_group(GROUP)
    settle(t)
    assert (1, multicast_mac(IPv4Address(GROUP))) in sw.mcast_snoop
    src.send_multicast(GROUP, count=3, interval_ms=1000)
    settle(t)
    assert m1.mcast_rx.get(GROUP, 0) == 3
    assert m2.mcast_rx.get(GROUP, 0) == 3
    assert other.mcast_rx.get(GROUP, 0) == 0        # snooping kept it off the non-member port


def test_leave_stops_delivery():
    t, sw, src, m1, m2, other = one_lan()
    m1.join_group(GROUP)
    settle(t)
    m1.leave_group(GROUP)
    settle(t)
    src.send_multicast(GROUP, count=2, interval_ms=1000)
    settle(t)
    assert m1.mcast_rx.get(GROUP, 0) == 0


def test_snooping_off_floods():
    t, sw, src, m1, m2, other = one_lan()
    sw.igmp_snooping = False
    m1.join_group(GROUP)
    settle(t)
    src.send_multicast(GROUP, count=1, interval_ms=1000)
    settle(t)
    # without snooping the group frame floods the VLAN; only joined hosts count it,
    # but a non-member still would if it joined -- here "other" did not, so it ignores it.
    assert m1.mcast_rx.get(GROUP, 0) == 1


def two_segments():
    """src-SW1-R-SW2-member, two subnets, R does multicast routing."""
    t = Topology()
    r = t.add_device("cisco-2911")
    sw1, sw2 = t.add_device("cisco-2960"), t.add_device("cisco-2960")
    src, member = t.add_device("pc"), t.add_device("pc")
    r1, r2 = list(r.ports.values())[:2]
    t.connect(src.nic, sw1.get_port("fa0/1"))
    t.connect(sw1.get_port("gi0/1"), r1)
    t.connect(member.nic, sw2.get_port("fa0/1"))
    t.connect(sw2.get_port("gi0/1"), r2)
    r1.ip = make_interface("10.0.1.1", "255.255.255.0")
    r2.ip = make_interface("10.0.2.1", "255.255.255.0")
    r1.set_admin(True)
    r2.set_admin(True)
    src.set_ip("10.0.1.10", "255.255.255.0")
    src.set_gateway("10.0.1.1")
    member.set_ip("10.0.2.10", "255.255.255.0")
    member.set_gateway("10.0.2.1")
    return t, r, src, member


def test_routed_multicast_reaches_other_segment():
    t, r, src, member = two_segments()
    r.mcast_routing = True
    member.join_group(GROUP)
    settle(t)
    assert IPv4Address(GROUP) in r.mroute and r.mroute[IPv4Address(GROUP)]
    src.send_multicast(GROUP, count=3, interval_ms=1000)
    settle(t)
    assert member.mcast_rx.get(GROUP, 0) == 3


def test_no_multicast_routing_stays_local():
    t, r, src, member = two_segments()
    # r.mcast_routing stays False
    member.join_group(GROUP)
    settle(t)
    src.send_multicast(GROUP, count=2, interval_ms=1000)
    settle(t)
    assert member.mcast_rx.get(GROUP, 0) == 0        # the router does not forward multicast


ERRORS = ("% Invalid", "% Incomplete", "% Ambiguous", "% Unknown", "syntax error")


def test_cisco_cli_enables_multicast_routing():
    t, r, src, member = two_segments()
    s = r.create_cli()
    out = []
    for line in ["enable", "configure terminal", "ip multicast-routing",
                 "interface gig0/0", "ip pim sparse-mode", "exit",
                 "interface gig0/1", "ip pim sparse-mode", "exit", "end"]:
        s.execute(line, out.append)
    assert not [o for o in out if any(m in o for m in ERRORS)]
    assert r.mcast_routing is True
    # show commands run without error
    for cmd in ("show ip mroute", "show ip igmp groups"):
        o2 = []
        s.execute(cmd, o2.append)
        assert "".join(o2).strip()
    # end to end over the configured router
    member.join_group(GROUP)
    settle(t)
    src.send_multicast(GROUP, count=2, interval_ms=1000)
    settle(t)
    assert member.mcast_rx.get(GROUP, 0) == 2


def test_multicast_survives_save_load():
    from netemu.core import persistence
    t, r, src, member = two_segments()
    r.mcast_routing = True
    member.join_group(GROUP)
    settle(t)
    t2 = persistence.topology_from_dict(persistence.topology_to_dict(t), Topology())
    r2 = next(d for d in t2.devices.values() if getattr(d, "mcast_routing", False))
    assert r2.mcast_routing is True
    m2 = next(d for d in t2.devices.values()
              if getattr(d, "mcast_groups", None) and IPv4Address(GROUP) in d.mcast_groups)
    assert m2 is not None
    settle(t2)                                       # re-announced IGMP report rebuilds mroute
    assert IPv4Address(GROUP) in r2.mroute


def test_mcast_lab_check():
    from netemu.core.lab import Check, run_check
    t, r, src, member = two_segments()
    # SRC and MEMBER are named by auto-generated names; give them stable names for the check
    src.hostname = "SRC"
    member.hostname = "RX"
    ok_off, _ = run_check(t, Check("mcast", ["SRC", GROUP, "RX"], ""))
    assert ok_off is False                           # no multicast routing -> no delivery
    r.mcast_routing = True
    ok_on, detail = run_check(t, Check("mcast", ["SRC", GROUP, "RX"], ""))
    assert ok_on is True and "received 3/3" in detail


def test_multicast_lab_resource_loads():
    from netemu.core import persistence
    import json
    import pathlib
    p = pathlib.Path("netemu/resources/labs/39-multicast.netemu")
    data = json.loads(p.read_text(encoding="utf-8"))
    t = persistence.topology_from_dict(data, Topology())
    assert t.lab is not None
    assert [c.kind for c in t.lab.checks] == ["mcast", "mcast"]


def test_igmp_decodes_in_analyzer():
    from netemu.core.packets import EthernetFrame, IPv4Packet, IgmpPacket, PROTO_IGMP
    from netemu.core.addresses import MacAddress
    from netemu.core import pcap
    pkt = IPv4Packet(IPv4Address("10.0.0.5"), IPv4Address(GROUP), 1,
                     IgmpPacket("report", IPv4Address(GROUP)), protocol=PROTO_IGMP)
    f = EthernetFrame(MacAddress(1), MacAddress(2), "IPv4", pkt)
    assert f.protocol == "IGMP"
    titles = [t for t, _ in f.layers()]
    assert "IGMP" in titles
    assert len(pcap.frame_bytes(f)) >= 42          # Ethernet + IPv4 + IGMP, no crash
