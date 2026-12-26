"""Lab assignments: parsing, automatic checks, persistence, GUI panel."""
from cli_helpers import run_all
from netemu.core.lab import Lab, evaluate, parse_checks
from netemu.core.persistence import topology_from_dict, topology_to_dict
from netemu.core.topology import Topology

CHECKS = """# comment
ping PC0 192.168.2.10 | PC0 reaches PC1
route R1 192.168.2.0/24 | R1 knows the far LAN
hostname R1 R1 | the router is named R1
ospf R1 1 | R1 has an OSPF neighbour"""


def lab_topology():
    t = Topology()
    r1, r2 = t.add_device("cisco-2911", "R1"), t.add_device("cisco-2911", "R2")
    a, b = t.add_device("pc", "PC0"), t.add_device("pc", "PC1")
    t.connect(a.nic, r1.get_port("gi0/0"))
    t.connect(r1.get_port("gi0/1"), r2.get_port("gi0/1"))
    t.connect(b.nic, r2.get_port("gi0/0"))
    for r, lan, wan in ((r1, "192.168.1.1", "10.0.0.1"), (r2, "192.168.2.1", "10.0.0.2")):
        run_all(r.create_cli(), f"enable\nconfigure terminal\nhostname {r.name}\ninterface gi0/0\n"
                                f"ip address {lan} 255.255.255.0\nno shutdown\ninterface gi0/1\n"
                                f"ip address {wan} 255.255.255.252\nno shutdown\nend")
    a.set_ip("192.168.1.10", "255.255.255.0")
    a.set_gateway("192.168.1.1")
    b.set_ip("192.168.2.10", "255.255.255.0")
    b.set_gateway("192.168.2.1")
    checks, errors = parse_checks(CHECKS)
    assert not errors and len(checks) == 4
    t.lab = Lab("OSPF lab", "Configure OSPF so that PC0 reaches PC1.", checks)
    return t, r1, r2


def test_checks_fail_then_pass_after_solution():
    t, r1, r2 = lab_topology()
    res = evaluate(t, t.lab)
    assert [ok for _, ok, _ in res] == [False, False, True, False]
    for r in (r1, r2):
        run_all(r.create_cli(), "enable\nconfigure terminal\nrouter ospf 1\nnetwork 0.0.0.0 255.255.255.255 area 0\nend")
    t.engine.run(max_time=45000)
    assert all(ok for _, ok, _ in evaluate(t, t.lab))


def test_lab_parsing_errors_and_persistence():
    assert parse_checks("pong A B | x\nping PC0 | y")[1] == ["1: unknown check 'pong'", "2: 'ping' needs 2 argument(s)"]
    t, r1, r2 = lab_topology()
    t2 = topology_from_dict(topology_to_dict(t), Topology())
    assert t2.lab.title == "OSPF lab" and len(t2.lab.checks) == 4


def test_apply_script_settles_one_minute_not_twice_the_clock():
    """engine.run(max_time) is relative: applying a solution must not double the virtual clock."""
    from netemu.core.lab import apply_script
    from netemu.core.topology import Topology
    t = Topology()
    t.add_device("pc", "PC0")
    t.engine.run(max_time=500000)
    t0 = t.engine.now
    apply_script(t, {})
    assert t.engine.now - t0 == 60000


def test_next_step_guides_to_first_failure():
    from netemu.core.lab import Lab, next_step
    t, _r1, _r2 = lab_topology()
    # a check that will fail: hostname mismatch
    checks, _ = parse_checks("hostname R1 R1 | named R1\nhostname R2 WRONG | named WRONG")
    lab = Lab("t", "task", checks)
    done, n, text, _hint = next_step(t, lab, "en")
    assert done is False and n == 2            # first check passes, second (WRONG) is the next step
    assert "WRONG" in text
    # when every check passes, done is True
    ok_checks, _ = parse_checks("hostname R1 R1 | named R1")
    done2, n2, _t, _h = next_step(t, Lab("t", "task", ok_checks), "en")
    assert done2 is True and n2 == 0


def test_tour_steps_lists_every_objective_with_status():
    from netemu.core.lab import Lab, tour_steps
    t, _r1, _r2 = lab_topology()
    checks, _ = parse_checks("hostname R1 R1 | named R1\nhostname R2 WRONG | named WRONG")
    steps = tour_steps(t, Lab("t", "task", checks), "en")
    assert [s["n"] for s in steps] == [1, 2]
    assert all(s["total"] == 2 for s in steps)
    assert steps[0]["ok"] is True and steps[1]["ok"] is False
    assert "WRONG" in steps[1]["text"] and steps[1]["hint"]        # failing step carries a diagnosis


def test_sdwan_check_verifies_preference_and_failover():
    from ipaddress import IPv4Address, IPv4Network

    from netemu.core.addresses import IPv4Interface, prefix_to_mask
    from netemu.core.devices.router import StaticRoute
    from netemu.core.lab import run_check
    t = Topology()
    r1, r2, r3 = (t.add_device("cisco-2911", n) for n in ("R1", "R2", "R3"))
    sw = t.add_device("cisco-2960", "SW")
    h = t.add_device("pc", "H")
    t.connect(r1.get_port("gi0/0"), r2.get_port("gi0/0"))
    t.connect(r1.get_port("gi0/1"), r3.get_port("gi0/0"))
    t.connect(r2.get_port("gi0/1"), sw.get_port("fa0/1"))
    t.connect(r3.get_port("gi0/1"), sw.get_port("fa0/2"))
    t.connect(h.nic, sw.get_port("fa0/3"))
    for r, n, a in ((r1, "gi0/0", "10.0.12.1/24"), (r2, "gi0/0", "10.0.12.2/24"),
                    (r1, "gi0/1", "10.0.13.1/24"), (r3, "gi0/0", "10.0.13.2/24"),
                    (r2, "gi0/1", "10.9.9.2/24"), (r3, "gi0/1", "10.9.9.3/24")):
        p = r.get_port(n); p.ip = IPv4Interface(a); p.set_admin(True)
    h.set_ip("10.9.9.9", prefix_to_mask(24)); h.set_gateway("10.9.9.2")
    r2.static_routes = [StaticRoute(IPv4Network("10.0.13.0/24"), IPv4Address("10.9.9.3"))]
    r3.static_routes = [StaticRoute(IPv4Network("10.0.12.0/24"), IPv4Address("10.9.9.2"))]
    t.engine.run(max_time=2000)
    checks, _ = parse_checks("sdwan R1 10.9.9.9 10.0.12.2 | prefers MPLS, fails over")
    assert run_check(t, checks[0])[0] is False                      # no policy yet
    r1.sdwan = [{"name": "DC", "match": "10.9.9.0/24", "paths": [
        {"nexthop": "10.0.12.2", "label": "MPLS", "loss": 0.0, "latency": 10.0, "sla_loss": 2.0, "sla_latency": 150.0},
        {"nexthop": "10.0.13.2", "label": "Internet", "loss": 0.0, "latency": 10.0, "sla_loss": 2.0,
         "sla_latency": 150.0}]}]
    assert run_check(t, checks[0])[0] is True                       # primary preferred, backup present
    assert r1.route_lookup(IPv4Address("10.9.9.9"))[1] == IPv4Address("10.0.12.2")   # check restored the state
