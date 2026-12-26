"""Native CLI for SRv6 / SD-WAN / BFD on the non-Cisco dialects (0.19.0).

Cisco is covered by ``test_sdwan.py``; here each of the other four vendors
configures the same vendor-neutral state through its own native CLI, and we
check that the state lands, survives a persistence round-trip and shows up in
the vendor's running-configuration / export.
"""
import pytest

from netemu.core.persistence import topology_from_dict, topology_to_dict
from netemu.core.topology import Topology


def _dev(t, name):
    return next(d for d in t.devices.values() if d.name == name)


def _run(cli, *cmds):
    bad = []
    for c in cmds:
        out = []
        cli.execute(c, out.append)
        s = "".join(out)
        if any(w in s for w in ("Invalid", "Ambiguous", "Incomplete", "nvalid", "rror:", "syntax error")):
            bad.append((c, s))
    return bad


def _text(cli, cmd):
    out = []
    cli.execute(cmd, out.append)
    return "".join(out)


# (model, config commands, show-config command, substrings the show-config must contain)
CASES = [
    ("huawei-ar2220", [
        "system-view",
        "segment-routing ipv6 locator 2001:db8:aaaa::/48",
        "segment-routing ipv6 policy TO_DC destination 2001:db8:dead::/64",
        "segment-routing ipv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3",
        "sdwan policy DC match 10.9.9.0/24",
        "sdwan policy DC path 10.0.12.2 transport MPLS",
        "sdwan policy DC path 10.0.13.2 sla loss 2 latency 150",
        "bfd session peer-ip 10.0.12.2 min-tx-interval 300 min-rx-interval 300 detect-multiplier 3",
        "quit",
    ], "display current-configuration",
        ["segment-routing ipv6 locator", "sdwan policy DC", "bfd session peer-ip 10.0.12.2"]),

    ("juniper-srx300", [
        "configure",
        "set protocols srv6 locator 2001:db8:aaaa::/48",
        "set protocols srv6 policy TO_DC destination 2001:db8:dead::/64",
        "set protocols srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3",
        "set protocols sdwan policy DC match 10.9.9.0/24",
        "set protocols sdwan policy DC path 10.0.12.2 transport MPLS",
        "set protocols sdwan policy DC path 10.0.13.2 sla loss 2 latency 150",
        "set protocols bfd neighbor 10.0.12.2 minimum-interval 300 multiplier 3",
        "commit", "exit",
    ], "show configuration",
        ["srv6 {", "sdwan {", "neighbor 10.0.12.2"]),

    ("extreme-x440g2", [
        "configure srv6 locator 2001:db8:aaaa::/48",
        "configure srv6 policy TO_DC destination 2001:db8:dead::/64",
        "configure srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3",
        "configure sdwan policy DC match 10.9.9.0/24",
        "configure sdwan policy DC path 10.0.12.2 transport MPLS",
        "configure sdwan policy DC path 10.0.13.2 sla loss 2 latency 150",
        "configure bfd neighbor 10.0.12.2 interval 300 min-rx 300 multiplier 3",
    ], "show configuration",
        ["configure srv6 locator", "configure sdwan policy DC", "configure bfd neighbor 10.0.12.2"]),

    ("mikrotik-rb4011", [
        "/routing srv6 set locator=2001:db8:aaaa::/48",
        "/routing srv6 policy add name=TO_DC dst=2001:db8:dead::/64 sids=2001:db8:aaaa::2,2001:db8:aaaa::3",
        "/routing sdwan policy add name=DC match=10.9.9.0/24",
        "/routing sdwan path add policy=DC nexthop=10.0.12.2 transport=MPLS",
        "/routing sdwan path add policy=DC nexthop=10.0.13.2 sla-loss=2 sla-latency=150",
        "/routing bfd session add peer-address=10.0.12.2 min-tx-interval=300 min-rx-interval=300 multiplier=3",
    ], "/export",
        ["/routing srv6", "/routing sdwan policy", "add peer-address=10.0.12.2"]),

    ("cisco-asa5506", [
        "enable", "configure terminal",
        "segment-routing srv6 locator 2001:db8:aaaa::/48",
        "segment-routing srv6 policy TO_DC destination 2001:db8:dead::/64",
        "segment-routing srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3",
        "sdwan policy DC match 10.9.9.0/24",
        "sdwan policy DC path 10.0.12.2 transport MPLS",
        "sdwan policy DC path 10.0.13.2 sla loss 2 latency 150",
        "bfd neighbor 10.0.12.2 interval 300 min_rx 300 multiplier 3",
        "exit",
    ], "show running-config",
        ["segment-routing srv6 locator", "sdwan policy DC", "bfd neighbor 10.0.12.2"]),

    ("fortigate-60f", [
        "config router srv6", "set locator 2001:db8:aaaa::/48", "end",
        "config router srv6-policy", 'edit "TO_DC"', "set destination 2001:db8:dead::/64",
        'set segment-list "2001:db8:aaaa::2 2001:db8:aaaa::3"', "next", "end",
        "config system sdwan-policy", 'edit "DC"', "set match 10.9.9.0/24", "next", "end",
        "config system sdwan-path", 'edit "1"', 'set policy "DC"', "set nexthop 10.0.12.2",
        "set transport MPLS", "next",
        'edit "2"', 'set policy "DC"', "set nexthop 10.0.13.2", "set sla-loss 2", "set sla-latency 150",
        "next", "end",
        "config router bfd-neighbor", 'edit "10.0.12.2"', "set min-tx 300", "set min-rx 300",
        "set multiplier 3", "next", "end",
    ], "show",
        ["set locator 2001:db8:aaaa::/48", "config system sdwan-policy", 'edit "10.0.12.2"']),
]


@pytest.mark.parametrize("model,cmds,show_cmd,needles", CASES, ids=[c[0] for c in CASES])
def test_vendor_srv6_sdwan_bfd_cli(model, cmds, show_cmd, needles):
    t = Topology()
    r = t.add_device(model, "R1")
    cli = r.create_cli()
    assert not _run(cli, *cmds)

    # state landed on the (vendor-neutral) device model
    assert str(r.srv6_locator) == "2001:db8:aaaa::/48"
    assert "TO_DC" in r.srv6_policies
    assert [str(s) for s in r.srv6_policies["TO_DC"].sids] == ["2001:db8:aaaa::2", "2001:db8:aaaa::3"]
    assert str(r.srv6_policies["TO_DC"].dst) == "2001:db8:dead::/64"
    dc = next(p for p in r.sdwan if p["name"] == "DC")
    assert dc["match"] == "10.9.9.0/24"
    assert [p["nexthop"] for p in dc["paths"]] == ["10.0.12.2", "10.0.13.2"]
    assert dc["paths"][0]["label"] == "MPLS"
    assert dc["paths"][1]["sla_loss"] == 2.0 and dc["paths"][1]["sla_latency"] == 150.0
    assert r.bfd["10.0.12.2"] == {"min_tx": 300, "min_rx": 300, "multiplier": 3}

    # persistence round-trips
    r2 = _dev(topology_from_dict(topology_to_dict(t), Topology()), "R1")
    assert str(r2.srv6_locator) == "2001:db8:aaaa::/48"
    assert [str(s) for s in r2.srv6_policies["TO_DC"].sids] == ["2001:db8:aaaa::2", "2001:db8:aaaa::3"]
    assert next(p for p in r2.sdwan if p["name"] == "DC")["paths"][0]["label"] == "MPLS"
    assert r2.bfd["10.0.12.2"]["multiplier"] == 3

    # the native running-config / export shows it
    shown = _text(cli, show_cmd)
    for needle in needles:
        assert needle in shown, (model, needle, shown)


# (model, commands that build a VRRP group then track a BFD neighbour)
TRACK_CASES = [
    ("huawei-ar2220", "gi0/0/0", [
        "system-view", "interface {port}", "vrrp vrid 1 virtual-ip 10.0.12.254",
        "vrrp vrid 1 track bfd peer-ip 10.0.13.2 reduced 30", "quit", "quit",
    ]),
    ("juniper-srx300", None, [
        "configure",
        "set interfaces {port} unit 0 family inet address 10.0.12.1/24 vrrp-group 1 virtual-address 10.0.12.254",
        "set interfaces {port} unit 0 family inet address 10.0.12.1/24 vrrp-group 1 track bfd-liveness 10.0.13.2 priority-cost 30",
        "commit", "exit",
    ]),
    ("extreme-x440g2", None, [
        "create vlan v12 tag 12", "configure vlan v12 ipaddress 10.0.12.1 255.255.255.0",
        "create vrrp vlan v12 vrid 1", "configure vrrp vlan v12 vrid 1 add 10.0.12.254",
        "configure vrrp vlan v12 vrid 1 track-bfd 10.0.13.2 reduce-priority 30",
    ]),
    ("mikrotik-rb4011", None, [
        "/interface vrrp add interface={port} name=vr1 vrid=1",
        "/interface vrrp set vr1 track-bfd=10.0.13.2 track-cost=30",
    ]),
]


@pytest.mark.parametrize("model,port_name,cmds", TRACK_CASES, ids=[c[0] for c in TRACK_CASES])
def test_vendor_vrrp_bfd_tracking_cli(model, port_name, cmds):
    from netemu.core.addresses import IPv4Interface
    t = Topology()
    r = t.add_device(model, "R1")
    port = r.get_port(port_name) if port_name else list(r.ports.values())[0]
    if model == "huawei-ar2220":
        port.ip = IPv4Interface("10.0.12.1/24")
        port.set_admin(True)
    cli = r.create_cli()
    assert not _run(cli, *[c.format(port=port.name) for c in cmds])

    g = next(iter(r.fhrp.groups.values()))
    assert g.track == ("10.0.13.2", 30)

    # tracking persists through save / load
    r2 = _dev(topology_from_dict(topology_to_dict(t), Topology()), "R1")
    g2 = next(iter(r2.fhrp.groups.values()))
    assert g2.track == ("10.0.13.2", 30)
