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


# ------------------------------------------------------------------- native CLI
def _run(cli, *cmds):
    bad = []
    for c in cmds:
        out = []
        cli.execute(c, out.append)
        s = "".join(out)
        if "Invalid" in s or "Ambiguous" in s or "Incomplete" in s:
            bad.append((c, s))
    return bad


def _running(cli):
    out = []
    cli.execute("show running-config", out.append)
    return "".join(out)


def test_srv6_cli_configures_and_round_trips():
    t, r1, r2, r3 = _srv6_topology()
    cli = r1.create_cli()
    assert not _run(cli, "enable", "configure terminal",
                    "segment-routing srv6 locator 2001:db8:aaaa::1/128",
                    "segment-routing srv6 policy TO_DC destination 2001:db8:dead::/64",
                    "segment-routing srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3", "end")
    assert "TO_DC" in r1.srv6_policies
    assert [str(s) for s in r1.srv6_policies["TO_DC"].sids] == ["2001:db8:aaaa::2", "2001:db8:aaaa::3"]
    assert _ping6(t, r1, "2001:db8:dead::9") == 3
    assert r1.srv6_stats.get("steered", 0) == 3
    rc = [ln for ln in _running(cli).splitlines() if "srv6" in ln]
    r1b = _dev(topology_from_dict(topology_to_dict(t), Topology()), "R1")
    cli2 = r1b.create_cli()
    assert not _run(cli2, "enable", "configure terminal", *rc, "end")
    assert str(r1b.srv6_policies["TO_DC"].dst) == "2001:db8:dead::/64"


def test_sdwan_cli_configures_and_round_trips():
    t, r1, r2, r3 = _sdwan_topology()
    r1.sdwan = []                                          # start clean, configure from the CLI
    cli = r1.create_cli()
    assert not _run(cli, "enable", "configure terminal",
                    "sdwan policy DC match 10.9.9.0/24",
                    "sdwan policy DC path 10.0.12.2 transport MPLS",
                    "sdwan policy DC path 10.0.12.2 sla loss 2 latency 150",
                    "sdwan policy DC path 10.0.13.2 transport Internet",
                    "sdwan policy DC path 10.0.13.2 sla loss 2 latency 150", "end")
    assert r1.route_lookup(IPv4Address("10.9.9.9"))[1] == IPv4Address("10.0.12.2")
    rc = [ln for ln in _running(cli).splitlines() if "sdwan" in ln]
    cli2 = _dev(topology_from_dict(topology_to_dict(t), Topology()), "R1").create_cli()
    assert not _run(cli2, "enable", "configure terminal", *rc, "end")


# ------------------------------------------------------------------- BFD
def _bfd_topology():
    """R1 reaches the data centre over a primary uplink through a switch (so the local
    port stays up when the far end fails) and a direct backup uplink."""
    t = Topology()
    r1, r2, r3 = (t.add_device("cisco-2911", n) for n in ("R1", "R2", "R3"))
    sw = t.add_device("cisco-2960", "SW1")
    t.connect(r1.get_port("gi0/0"), sw.get_port("fa0/1"))      # primary via switch
    t.connect(r2.get_port("gi0/0"), sw.get_port("fa0/2"))
    t.connect(r1.get_port("gi0/1"), r3.get_port("gi0/0"))      # backup, direct

    def ip4(r, name, addr):
        p = r.get_port(name)
        p.ip = IPv4Interface(addr)
        p.set_admin(True)
    ip4(r1, "gi0/0", "10.0.12.1/24")
    ip4(r2, "gi0/0", "10.0.12.2/24")
    ip4(r1, "gi0/1", "10.0.13.1/24")
    ip4(r3, "gi0/0", "10.0.13.2/24")
    r1.sdwan = [{"name": "DC", "match": "10.9.9.0/24", "paths": [
        {"nexthop": "10.0.12.2", "label": "MPLS", "loss": 0.0, "latency": 10.0, "sla_loss": 2.0, "sla_latency": 150.0},
        {"nexthop": "10.0.13.2", "label": "Internet", "loss": 0.0, "latency": 10.0, "sla_loss": 2.0,
         "sla_latency": 150.0}]}]
    r1.bfd = {"10.0.12.2": {"min_tx": 300, "min_rx": 300, "multiplier": 3}}
    t.engine.run(max_time=3000)
    return t, r1, r2, r3


def test_bfd_withdraws_sdwan_path_on_far_end_failure():
    t, r1, r2, r3 = _bfd_topology()
    dst = IPv4Address("10.9.9.9")
    assert r1._bfd_up("10.0.12.2")
    assert r1.route_lookup(dst)[1] == IPv4Address("10.0.12.2")       # primary while the neighbour is up
    r2.get_port("gi0/0").set_admin(False)                           # far end down; R1's local port stays up
    t.engine.run(max_time=2000)
    assert r1.get_port("gi0/0").is_up                               # link to the switch is still up
    assert not r1._bfd_up("10.0.12.2")                             # but BFD detects the neighbour is gone
    assert r1.route_lookup(dst)[1] == IPv4Address("10.0.13.2")      # failed over to the backup


def test_bfd_tracking_steps_down_fhrp_priority():
    from netemu.core.cli.base import fhrp_set
    t = Topology()
    r1, up = t.add_device("cisco-2911", "R1"), t.add_device("cisco-2911", "UP")
    sw = t.add_device("cisco-2960", "SW")
    r2 = t.add_device("cisco-2911", "R2")
    t.connect(r1.get_port("gi0/0"), sw.get_port("fa0/1"))
    t.connect(r2.get_port("gi0/0"), sw.get_port("fa0/2"))
    t.connect(r1.get_port("gi0/1"), up.get_port("gi0/0"))
    for r, a in ((r1, "10.0.0.1/24"), (r2, "10.0.0.2/24")):
        p = r.get_port("gi0/0"); p.ip = IPv4Interface(a); p.set_admin(True)
    p = r1.get_port("gi0/1"); p.ip = IPv4Interface("10.9.0.1/24"); p.set_admin(True)
    p = up.get_port("gi0/0"); p.ip = IPv4Interface("10.9.0.9/24"); p.set_admin(True)
    fhrp_set(r1, r1.get_port("gi0/0"), "hsrp", 1, "vip", "10.0.0.254", False)
    fhrp_set(r1, r1.get_port("gi0/0"), "hsrp", 1, "priority", 120, False)
    fhrp_set(r1, r1.get_port("gi0/0"), "hsrp", 1, "track", ("10.9.0.9", 30), False)
    r1.bfd = {"10.9.0.9": {"min_tx": 300, "min_rx": 300, "multiplier": 3}}
    t.engine.run(max_time=2000)
    g = next(iter(r1.fhrp.groups.values()))
    assert r1.fhrp.eff_priority(g) == 120
    up.get_port("gi0/0").set_admin(False)
    t.engine.run(max_time=1000)
    assert not r1._bfd_up("10.9.0.9")
    assert r1.fhrp.eff_priority(g) == 90                             # 120 - 30 decrement


def test_bfd_and_track_persist_round_trip():
    t, r1, r2, r3 = _bfd_topology()
    from netemu.core.cli.base import fhrp_set
    fhrp_set(r1, r1.get_port("gi0/1"), "vrrp", 2, "vip", "10.0.13.254", False)
    fhrp_set(r1, r1.get_port("gi0/1"), "vrrp", 2, "track", ("10.0.12.2", 20), False)
    r1b = _dev(topology_from_dict(topology_to_dict(t), Topology()), "R1")
    assert r1b.bfd == {"10.0.12.2": {"min_tx": 300, "min_rx": 300, "multiplier": 3}}
    g = next(g for g in r1b.fhrp.groups.values() if g.proto == "vrrp")
    assert g.track == ("10.0.12.2", 20)


# ------------------------------------------------------------------- real BFD control packets
def _bfd_pair():
    """R1 and R2 on one subnet through a switch; BFD configured on BOTH ends via CLI."""
    t = Topology()
    r1, r2 = t.add_device("cisco-2911", "R1"), t.add_device("cisco-2911", "R2")
    sw = t.add_device("cisco-2960", "SW")
    t.connect(r1.get_port("gi0/0"), sw.get_port("fa0/1"))
    t.connect(r2.get_port("gi0/0"), sw.get_port("fa0/2"))
    for r, a in ((r1, "10.0.12.1/24"), (r2, "10.0.12.2/24")):
        p = r.get_port("gi0/0"); p.ip = IPv4Interface(a); p.set_admin(True)

    def cli(r, *cmds):
        c = r.create_cli()
        for cmd in cmds:
            c.execute(cmd, lambda s: None)
    cli(r1, "enable", "configure terminal", "bfd neighbor 10.0.12.2", "end")
    cli(r2, "enable", "configure terminal", "bfd neighbor 10.0.12.1", "end")
    return t, r1, r2


def test_bfd_session_comes_up_from_control_packets():
    t, r1, r2 = _bfd_pair()
    assert r1.bfd_proto.up("10.0.12.2") is None            # no packets yet -> no real verdict
    t.engine.run(max_time=3000)
    # the three-way handshake converged, driven by packets exchanged both ways
    assert r1.bfd_proto.sessions["10.0.12.2"].state == "Up"
    assert r2.bfd_proto.sessions["10.0.12.1"].state == "Up"
    assert r1.bfd_proto.sessions["10.0.12.2"].last_rx is not None
    assert r1._bfd_up("10.0.12.2") and r2._bfd_up("10.0.12.1")


def test_bfd_detection_timer_fails_and_recovers():
    t, r1, r2 = _bfd_pair()
    t.engine.run(max_time=3000)
    assert r1._bfd_up("10.0.12.2")
    r2.get_port("gi0/0").set_admin(False)                  # peer stops sending
    t.engine.run(max_time=2000)
    assert r1.bfd_proto.sessions["10.0.12.2"].state == "Down"   # detection timer expired
    assert not r1._bfd_up("10.0.12.2")
    r2.get_port("gi0/0").set_admin(True)                   # peer comes back
    t.engine.run(max_time=3000)
    assert r1._bfd_up("10.0.12.2")                         # session re-establishes


def test_bfd_single_ended_falls_back_to_computed():
    """Only the near end runs BFD: no session forms, so computed liveness is used."""
    t, r1, r2 = _bfd_pair()
    r2.bfd = {}                                            # strip R2's BFD config
    r2.bfd_proto.reset()
    t.engine.run(max_time=3000)
    assert r1.bfd_proto.up("10.0.12.2") is None            # no packets from the peer
    assert r1._bfd_up("10.0.12.2")                         # falls back to computed (R2 iface up)


def test_bfd_control_packet_serializes_into_pcap():
    import struct

    from netemu.core import pcap
    from netemu.core.packets import IPv4Packet, UdpDatagram
    from netemu.core.routing.bfd import BFD_PORT, BfdPacket
    msg = BfdPacket("Up", 0x1234, 0x5678, 300, 300, 3)
    pkt = IPv4Packet(IPv4Address("10.0.12.1"), IPv4Address("10.0.12.2"), 255,
                     UdpDatagram(49152, BFD_PORT, msg), 17)
    proto, l4 = pcap._l4(pkt)
    assert proto == 17 and len(l4) == 8 + 24               # UDP header + 24-byte BFD control packet
    sta_byte = l4[8 + 1]
    assert (sta_byte >> 6) == 3                            # State field = Up
    my, your = struct.unpack("!II", l4[8 + 4:8 + 12])
    assert (my, your) == (0x1234, 0x5678)


def _bfd_cli(r, *tail):
    c = r.create_cli()
    for cmd in ("enable", "configure terminal", *tail, "end"):
        c.execute(cmd, lambda s: None)


def test_bfd_echo_mode_loops_packets():
    t, r1, r2 = _bfd_pair()
    r1.bfd, r2.bfd = {}, {}                                 # redo via CLI with echo
    r1.bfd_proto.reset(); r2.bfd_proto.reset()
    _bfd_cli(r1, "bfd neighbor 10.0.12.2 echo")
    _bfd_cli(r2, "bfd neighbor 10.0.12.1 echo")
    t.engine.run(max_time=3000)
    s1 = r1.bfd_proto.sessions["10.0.12.2"]
    assert s1.state == "Up" and s1.echo_rx is not None     # echoes are being looped back
    assert r1._bfd_up("10.0.12.2")


def test_bfd_authentication_matches_and_rejects():
    # matching keys -> session up
    t, r1, r2 = _bfd_pair()
    r1.bfd, r2.bfd = {}, {}
    r1.bfd_proto.reset(); r2.bfd_proto.reset()
    _bfd_cli(r1, "bfd neighbor 10.0.12.2 authentication md5 key S3cret key-id 1")
    _bfd_cli(r2, "bfd neighbor 10.0.12.1 authentication md5 key S3cret key-id 1")
    t.engine.run(max_time=3000)
    assert r1._bfd_up("10.0.12.2")

    # mismatched keys -> packets are discarded, session stays down (strict: no computed fallback)
    t2, a, b = _bfd_pair()
    a.bfd, b.bfd = {}, {}
    a.bfd_proto.reset(); b.bfd_proto.reset()
    _bfd_cli(a, "bfd neighbor 10.0.12.2 authentication md5 key RightKey key-id 1")
    _bfd_cli(b, "bfd neighbor 10.0.12.1 authentication md5 key WrongKey key-id 1")
    t2.engine.run(max_time=3000)
    assert a.bfd_proto.sessions["10.0.12.2"].state == "Down"
    assert not a._bfd_up("10.0.12.2")


def test_bfd_echo_and_auth_persist_round_trip():
    t, r1, r2 = _bfd_pair()
    r1.bfd = {}
    r1.bfd_proto.reset()
    _bfd_cli(r1, "bfd neighbor 10.0.12.2 echo",
             "bfd neighbor 10.0.12.2 authentication sha1 key hunter2 key-id 7")
    r1b = _dev(topology_from_dict(topology_to_dict(t), Topology()), "R1")
    e = r1b.bfd["10.0.12.2"]
    assert e["echo"] is True
    assert e["auth"] == {"type": "sha1", "keyid": 7, "key": "hunter2"}


# ------------------------------------------------------------------- SRH in pcap
def test_srv6_srh_serializes_into_pcap():
    import struct

    from netemu.core import pcap
    from netemu.core.routing.srv6 import Srh
    from netemu.core.stack.ipv6 import IPv6Packet

    class _Icmp6:
        type, code, ident, seq, target = 128, 0, 1, 1, None
    srh = Srh((IPv6Address("2001:db8:aaaa::2"), IPv6Address("2001:db8:aaaa::3")), IPv6Address("2001:db8:dead::9"))
    pkt = IPv6Packet(IPv6Address("2001:db8:12::1"), IPv6Address("2001:db8:aaaa::2"), 64, _Icmp6(), 58, srh)
    b = pcap.ipv6_bytes(pkt)
    assert b[6] == 43                                               # IPv6 next header = Routing (SRH)
    srh_nh, ext_len, rtype, segs_left, last, flags = struct.unpack("!BBBBBB", b[40:46])
    assert rtype == 4 and srh_nh == 58 and segs_left == 2 and last == 2
    segs = [str(IPv6Address(b[48 + 16 * i:64 + 16 * i])) for i in range(last + 1)]
    assert segs[0] == "2001:db8:dead::9"                            # SL[0] is the final destination
    assert b[48 + 16 * (last + 1)] == 128                          # the ICMPv6 echo follows the SRH
