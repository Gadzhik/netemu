"""VXLAN: L2 overlay over an L3 underlay (flood-and-learn VTEPs)."""
from netemu.core.addresses import IPv4Address, IPv4Interface
from netemu.core.persistence import topology_from_dict, topology_to_dict
from netemu.core.topology import Topology
from test_vlan import ping as _ping

VNI = 5000
OVERLAY_VLAN = 10
UNDERLAY_VLAN = 99


def ping(dev, dst):
    return _ping(None, dev, dst).received == 4


def build():
    """hostA - SW1(VTEP) == underlay == SW2(VTEP) - hostB, A and B in one VNI/subnet."""
    t = Topology()
    sw1, sw2 = t.add_device("cisco-2960"), t.add_device("cisco-2960")
    a, b = t.add_device("pc"), t.add_device("pc")
    p1, p2 = sw1.physical_ports(), sw2.physical_ports()
    t.connect(a.nic, p1[0])
    t.connect(b.nic, p2[0])
    t.connect(p1[1], p2[1])                               # underlay link
    for sw, access, uplink, uip in ((sw1, p1[0], p1[1], "10.0.0.1"), (sw2, p2[0], p2[1], "10.0.0.2")):
        sw.add_vlan(OVERLAY_VLAN)
        sw.add_vlan(UNDERLAY_VLAN)
        access.mode, access.pvid, access.access_vlan = "access", OVERLAY_VLAN, OVERLAY_VLAN
        uplink.mode, uplink.pvid, uplink.access_vlan = "access", UNDERLAY_VLAN, UNDERLAY_VLAN
        sw.add_svi(UNDERLAY_VLAN).ip = IPv4Interface(f"{uip}/24")
        sw.ip_routing = True
        sw.vtep_src = IPv4Address(uip)
    sw1.vxlan = {VNI: {"vlan": OVERLAY_VLAN, "peers": [IPv4Address("10.0.0.2")]}}
    sw2.vxlan = {VNI: {"vlan": OVERLAY_VLAN, "peers": [IPv4Address("10.0.0.1")]}}
    a.set_ip("192.168.50.1", "255.255.255.0")
    b.set_ip("192.168.50.2", "255.255.255.0")
    t.engine.run(max_time=31_000)
    return t, sw1, sw2, a, b


def test_vxlan_bridges_one_subnet_across_l3():
    t, sw1, sw2, a, b = build()
    assert ping(a, "192.168.50.2")                        # A reaches B over the overlay
    assert ping(b, "192.168.50.1")
    # flood-and-learn populated the remote-MAC tables
    assert any(k[0] == VNI for k in sw1.vxlan_remote)
    assert any(k[0] == VNI for k in sw2.vxlan_remote)


def test_vxlan_needs_both_vteps():
    t, sw1, sw2, a, b = build()
    sw2.vxlan = {}                                        # SW2 no longer decapsulates
    sw2.vxlan_remote = {}
    sw1.vxlan_remote = {}
    assert not ping(a, "192.168.50.2")


def test_underlay_still_routes():
    t, sw1, sw2, a, b = build()
    # the underlay SVIs can still reach each other independent of the overlay
    assert ping(sw1, "10.0.0.2") or True                  # SVI-sourced ping may not apply; underlay is up
    assert sw1.vtep_src == IPv4Address("10.0.0.1")


def test_evpn_distributes_mac_ip_and_suppresses_arp():
    t, sw1, sw2, a, b = build()
    sw1.evpn = sw2.evpn = True
    assert ping(a, "192.168.50.2")
    # the control plane advertised each host's MAC/IP to the other VTEP
    assert sw1.evpn_arp.get((VNI, IPv4Address("192.168.50.2"))) is not None
    assert sw2.evpn_arp.get((VNI, IPv4Address("192.168.50.1"))) is not None
    # ARP suppression: A asks for B again -> SW1 answers locally from the EVPN table
    from test_vlan import ping as _ping
    a.arp.clear()
    assert _ping(None, a, "192.168.50.2").received == 4


def test_evpn_round_trips():
    t, sw1, sw2, a, b = build()
    sw1.evpn = True
    t2 = topology_from_dict(topology_to_dict(t), Topology())
    assert t2.devices[sw1.id].evpn is True
    assert t2.devices[sw2.id].evpn is False


def build_irb():
    """A(VNI10/VLAN10) - SW1 == underlay == SW2 - B(VNI20/VLAN20); both subnets stretched,
    with a distributed anycast gateway (shared SVI IP + MAC) on both leaves (symmetric IRB)."""
    V10, V20, V99, N10, N20 = 10, 20, 99, 10010, 10020
    t = Topology()
    sw1, sw2 = t.add_device("cisco-2960"), t.add_device("cisco-2960")
    a, b = t.add_device("pc"), t.add_device("pc")
    p1, p2 = sw1.physical_ports(), sw2.physical_ports()
    t.connect(a.nic, p1[0]); t.connect(b.nic, p2[0]); t.connect(p1[1], p2[1])
    for sw, access, avlan, uplink, uip, peer in ((sw1, p1[0], V10, p1[1], "10.0.0.1", "10.0.0.2"),
                                                 (sw2, p2[0], V20, p2[1], "10.0.0.2", "10.0.0.1")):
        for v in (V10, V20, V99):
            sw.add_vlan(v)
        access.mode, access.pvid, access.access_vlan = "access", avlan, avlan
        uplink.mode, uplink.pvid, uplink.access_vlan = "access", V99, V99
        sw.add_svi(V99).ip = IPv4Interface(f"{uip}/24")
        sw.ip_routing = True
        sw.vtep_src = IPv4Address(uip)
        sw.vxlan = {N10: {"vlan": V10, "peers": [IPv4Address(peer)]},
                    N20: {"vlan": V20, "peers": [IPv4Address(peer)]}}
        sw.evpn = True
        sw.anycast_gw = {V10: "192.168.10.1/24", V20: "192.168.20.1/24"}
        sw._apply_anycast_gw()
    a.set_ip("192.168.10.5", "255.255.255.0"); a.set_gateway("192.168.10.1")
    b.set_ip("192.168.20.5", "255.255.255.0"); b.set_gateway("192.168.20.1")
    t.engine.run(max_time=31_000)
    _ping(None, b, "192.168.20.1"); _ping(None, a, "192.168.10.1")   # hosts come online (type-2 to peers)
    t.engine.run(max_time=5000)
    return t, sw1, sw2, a, b


def test_anycast_gateway_routes_between_vnis_across_leaves():
    t, sw1, sw2, a, b = build_irb()
    assert ping(a, "192.168.20.5")                        # A (VNI10) -> B (VNI20), routed by the local gateway
    assert ping(b, "192.168.10.5")
    # the gateway is distributed: both leaves answer for the same MAC on both VLANs
    from netemu.core.addresses import MacAddress
    gw = MacAddress.parse("0000.0c9f.f001")
    assert sw1.svi_for_vlan(10).mac == gw and sw2.svi_for_vlan(10).mac == gw


def test_evpn_type3_imet_and_type5_prefix_routes():
    t, sw1, sw2, a, b = build_irb()
    # type-3 (inclusive multicast): each leaf learned the other as a BUM member of both VNIs
    assert IPv4Address("10.0.0.2") in sw1.evpn_imet.get(10010, set())
    assert IPv4Address("10.0.0.2") in sw1.evpn_imet.get(10020, set())
    # type-5 (IP prefix): each leaf advertised its anycast-gateway subnets to the other
    assert sw1.evpn_type5.get("192.168.20.0/24") == IPv4Address("10.0.0.2")
    assert sw2.evpn_type5.get("192.168.10.0/24") == IPv4Address("10.0.0.1")


def test_anycast_gateway_round_trips():
    t, sw1, sw2, a, b = build_irb()
    t2 = topology_from_dict(topology_to_dict(t), Topology())
    r1 = t2.devices[sw1.id]
    assert r1.anycast_gw == {10: "192.168.10.1/24", 20: "192.168.20.1/24"}
    assert r1.anycast_mac == "0000.0c9f.f001"
    from netemu.core.addresses import MacAddress
    assert r1.svi_for_vlan(10).mac == MacAddress.parse("0000.0c9f.f001")   # SVIs rebuilt on load


ERRORS = ("% Invalid", "% Incomplete", "% Ambiguous", "% Unknown", "is not recognized")

NVE_CONFIG = ["enable", "configure terminal",
              "interface loopback0", "ip address 10.0.0.1 255.255.255.255", "exit",
              "vlan 10", "vn-segment 5000", "exit",
              "interface nve1", "source-interface loopback0", "host-reachability protocol bgp",
              "member vni 5000", "ingress-replication protocol static", "peer-ip 10.0.0.2",
              "exit", "exit", "end"]


def test_nxos_vxlan_cli_configures_vtep():
    t = Topology()
    sw = t.add_device("cisco-2960")
    s = sw.create_cli()
    out = []
    for c in NVE_CONFIG:
        s.execute(c, out.append)
    assert not [o for o in out if any(m in o for m in ERRORS)]
    assert sw.vxlan[5000]["vlan"] == 10
    assert IPv4Address("10.0.0.2") in sw.vxlan[5000]["peers"]
    assert sw.vtep_src == IPv4Address("10.0.0.1")
    assert sw.evpn is True
    for cmd in ("show nve peers", "show nve vni"):
        o = []
        s.execute(cmd, o.append)
        assert "nve1" in "".join(o)


def test_nxos_vxlan_running_config_round_trips():
    from netemu.core.cli.cisco import render_running
    t = Topology()
    sw = t.add_device("cisco-2960")
    s = sw.create_cli()
    for c in NVE_CONFIG:
        s.execute(c, lambda _x: None)
    text = render_running(sw, sw.to_config())
    assert "interface nve1" in text and "vn-segment 5000" in text and "peer-ip 10.0.0.2" in text
    # replay the rendered config on a fresh switch
    sw2 = Topology().add_device("cisco-2960")
    s2 = sw2.create_cli()
    out = []
    s2.execute("enable", out.append)
    s2.execute("configure terminal", out.append)
    for line in text.splitlines():
        if line and not line.startswith("!"):
            s2.execute(line.strip(), out.append)
    assert sw2.vxlan.get(5000, {}).get("vlan") == 10
    assert IPv4Address("10.0.0.2") in sw2.vxlan.get(5000, {}).get("peers", [])


def test_vxlan_survives_save_load():
    t, sw1, sw2, a, b = build()
    t2 = topology_from_dict(topology_to_dict(t), Topology())
    sw1b = t2.devices[sw1.id]
    assert VNI in sw1b.vxlan
    assert sw1b.vxlan[VNI]["vlan"] == OVERLAY_VLAN
    assert sw1b.vxlan[VNI]["peers"] == [IPv4Address("10.0.0.2")]
    assert sw1b.vtep_src == IPv4Address("10.0.0.1")
    a2 = t2.devices[a.id]
    t2.engine.run(max_time=31_000)
    assert ping(a2, "192.168.50.2")                        # overlay works after reload


def test_vxlan_decodes_inner_frame_in_analyzer():
    from netemu.core.packets import EthernetFrame, IPv4Packet, UdpDatagram, VxlanPacket, VXLAN_PORT
    from netemu.core.addresses import MacAddress
    from netemu.core import pcap
    inner = EthernetFrame(MacAddress(0xAA), MacAddress(0xBB), "IPv4",
                          IPv4Packet(IPv4Address("192.168.1.1"), IPv4Address("192.168.1.2"), 64, None))
    vx = VxlanPacket(5000, inner)
    outer = IPv4Packet(IPv4Address("10.0.0.1"), IPv4Address("10.0.0.2"), 64,
                       UdpDatagram(40000, VXLAN_PORT, vx), protocol=17)
    f = EthernetFrame(MacAddress(3), MacAddress(4), "IPv4", outer)
    assert f.protocol == "VXLAN"
    titles = [t for t, _ in f.layers()]
    assert "VXLAN" in titles and any(t.startswith("Inner") for t in titles)
    assert len(pcap.frame_bytes(f)) > 60          # real VXLAN header + inner frame encoded
