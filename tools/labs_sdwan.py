"""Ready-made SRv6 and SD-WAN labs (40-41).  Imported by make_labs.py.

40. SRv6 -- steer traffic to the data centre through an explicit segment list
    (R1 -> via R2 -> via R3), even though plain IPv6 routing already reaches it.
41. SD-WAN -- prefer the MPLS uplink for the data centre and fail over to the
    Internet uplink when the primary breaches its SLA (BFD watches the neighbour).
"""
from __future__ import annotations

from netemu.core.topology import Topology


def _host(dev, ip, gw=None):
    from netemu.core.addresses import prefix_to_mask
    a, _, plen = ip.partition("/")
    dev.set_ip(a, prefix_to_mask(int(plen or 24)))
    if gw:
        dev.set_gateway(gw)


def _cli(dev, text):
    s = dev.create_cli()
    for line in text.strip().splitlines():
        s.execute(line, lambda x: None)


# ------------------------------------------------------------------------------------ 40. SRv6
def srv6_lab():
    t = Topology()
    r1 = t.add_device("cisco-2911", "R1", 180, 200)
    r2 = t.add_device("cisco-2911", "R2", 400, 200)
    r3 = t.add_device("cisco-2911", "R3", 620, 200)
    t.connect(r1.get_port("gi0/0"), r2.get_port("gi0/0"))
    t.connect(r2.get_port("gi0/1"), r3.get_port("gi0/0"))
    # Base network: IPv6 routing, interface addresses, End-SID loopbacks and static routes
    # are all pre-configured, so the destination is already reachable natively.  Only the
    # SRv6 policy is missing -- that is what the student adds.
    _cli(r1, """enable
configure terminal
ipv6 unicast-routing
interface gi0/0
ipv6 address 2001:db8:12::1/64
no shutdown
interface loopback0
ipv6 address 2001:db8:aaaa::1/128
exit
ipv6 route 2001:db8:aaaa::2/128 2001:db8:12::2
ipv6 route 2001:db8:aaaa::3/128 2001:db8:12::2
ipv6 route 2001:db8:23::/64 2001:db8:12::2
ipv6 route 2001:db8:dead::/64 2001:db8:12::2
end""")
    _cli(r2, """enable
configure terminal
ipv6 unicast-routing
interface gi0/0
ipv6 address 2001:db8:12::2/64
no shutdown
interface gi0/1
ipv6 address 2001:db8:23::2/64
no shutdown
interface loopback0
ipv6 address 2001:db8:aaaa::2/128
exit
ipv6 route 2001:db8:aaaa::3/128 2001:db8:23::3
ipv6 route 2001:db8:dead::/64 2001:db8:23::3
end""")
    _cli(r3, """enable
configure terminal
ipv6 unicast-routing
interface gi0/0
ipv6 address 2001:db8:23::3/64
no shutdown
interface loopback0
ipv6 address 2001:db8:aaaa::3/128
interface loopback1
ipv6 address 2001:db8:dead::9/128
exit
ipv6 route 2001:db8:aaaa::1/128 2001:db8:23::2
ipv6 route 2001:db8:aaaa::2/128 2001:db8:23::2
ipv6 route 2001:db8:12::/64 2001:db8:23::2
end""")
    text = """**SRv6 (Segment Routing over IPv6).** Три маршрутизатора соединены в линию: R1 — R2 — R3. Дата-центр за R3 имеет адрес `2001:db8:dead::9`. Обычная IPv6-маршрутизация уже работает — пинг до дата-центра проходит напрямую. Нужно заставить трафик к дата-центру идти по явному списку сегментов: сначала через R2, затем через R3.

У каждого маршрутизатора есть End-SID (loopback в блоке `2001:db8:aaaa::/48`): R2 — `2001:db8:aaaa::2`, R3 — `2001:db8:aaaa::3`.

1. Откройте **«Инструменты → SD-WAN и SRv6»** (`Ctrl+Shift+G`) и посмотрите раздел SRv6. Политик пока нет.
2. На **R1** задайте локатор и политику SRv6, которая направляет префикс `2001:db8:dead::/64` через список сегментов `2001:db8:aaaa::2` → `2001:db8:aaaa::3`. В CLI: `segment-routing srv6 locator 2001:db8:aaaa::1/128`, затем `segment-routing srv6 policy TO_DC destination 2001:db8:dead::/64` и `segment-routing srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3`.
3. Выполните пинг с R1 на `2001:db8:dead::9` и проверьте счётчики: R1 должен «направить» (steer) пакеты, R2 — отработать End, R3 — извлечь (`show segment-routing srv6`).

Чем SRv6-инкапсуляция отличается от обычной маршрутизации, если пакет и так доходил до дата-центра?"""
    checks = "srv6 R1 2001:db8:dead::9 | R1 направляет трафик к дата-центру через список сегментов SRv6"
    script = {"R1": """enable
configure terminal
segment-routing srv6 locator 2001:db8:aaaa::1/128
segment-routing srv6 policy TO_DC destination 2001:db8:dead::/64
segment-routing srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3
end"""}
    return t, "40-srv6", "SRv6: маршрутизация по сегментам", text, checks, script, \
        "Политика SRv6 на R1 заворачивает трафик к 2001:db8:dead::/64 в список сегментов aaaa::2 → aaaa::3, " \
        "поэтому он проходит через заданные точки, а не кратчайшим путём."


# ------------------------------------------------------------------------------------ 41. SD-WAN
def sdwan_lab():
    t = Topology()
    r1 = t.add_device("cisco-2911", "R1", 180, 220)
    r2 = t.add_device("cisco-2911", "R2", 420, 120)
    r3 = t.add_device("cisco-2911", "R3", 420, 320)
    sw = t.add_device("cisco-2960", "SW1", 620, 220)
    h = t.add_device("server", "DC", 800, 220)
    t.connect(r1.get_port("gi0/0"), r2.get_port("gi0/0"))        # MPLS uplink
    t.connect(r1.get_port("gi0/1"), r3.get_port("gi0/0"))        # Internet uplink
    t.connect(r2.get_port("gi0/1"), sw.get_port("Fa0/1"))
    t.connect(r3.get_port("gi0/1"), sw.get_port("Fa0/2"))
    t.connect(h.nic, sw.get_port("Fa0/3"))
    _host(h, "10.9.9.9/24", "10.9.9.2")
    _cli(r1, """enable
configure terminal
interface gi0/0
ip address 10.0.12.1 255.255.255.0
no shutdown
interface gi0/1
ip address 10.0.13.1 255.255.255.0
no shutdown
end""")
    _cli(r2, """enable
configure terminal
interface gi0/0
ip address 10.0.12.2 255.255.255.0
no shutdown
interface gi0/1
ip address 10.9.9.2 255.255.255.0
no shutdown
exit
ip route 10.0.13.0 255.255.255.0 10.9.9.3
end""")
    _cli(r3, """enable
configure terminal
interface gi0/0
ip address 10.0.13.2 255.255.255.0
no shutdown
interface gi0/1
ip address 10.9.9.3 255.255.255.0
no shutdown
exit
ip route 10.0.12.0 255.255.255.0 10.9.9.2
end""")
    text = """**SD-WAN (выбор пути по политике).** Офис (R1) подключён к дата-центру `10.9.9.0/24` по двум каналам: быстрый **MPLS** через R2 (next-hop `10.0.12.2`) и дешёвый **Internet** через R3 (next-hop `10.0.13.2`). Оба канала рабочие, но у R1 пока нет SD-WAN-политики, и трафик идёт как попало по обычной таблице маршрутов.

1. Откройте **«Инструменты → SD-WAN и SRv6»** (`Ctrl+Shift+G`) и посмотрите раздел SD-WAN.
2. На **R1** создайте политику для префикса `10.9.9.0/24` с двумя путями: основной — MPLS (`10.0.12.2`), резервный — Internet (`10.0.13.2`). Задайте границу SLA по потерям (например, 2%). В CLI: `sdwan policy DC match 10.9.9.0/24`, `sdwan policy DC path 10.0.12.2 transport MPLS`, `sdwan policy DC path 10.0.12.2 sla loss 2 latency 150`, затем те же команды для `10.0.13.2` (Internet).
3. По желанию включите BFD на основной канал (`bfd neighbor 10.0.12.2`): так R1 быстро заметит отказ соседа и переключится на резерв.
4. Проверьте `show sdwan policy`: трафик к дата-центру должен идти по MPLS (`★`), а при превышении SLA — уходить на Internet.

Чем выбор пути по SLA отличается от обычной метрики маршрута?"""
    checks = """sdwan R1 10.9.9.9 10.0.12.2 | R1 предпочитает MPLS и уходит на резерв при нарушении SLA
ping R1 10.9.9.9 | R1 достаёт дата-центр через SD-WAN"""
    script = {"R1": """enable
configure terminal
sdwan policy DC match 10.9.9.0/24
sdwan policy DC path 10.0.12.2 transport MPLS
sdwan policy DC path 10.0.12.2 sla loss 2 latency 150
sdwan policy DC path 10.0.13.2 transport Internet
sdwan policy DC path 10.0.13.2 sla loss 2 latency 150
bfd neighbor 10.0.12.2
end"""}
    return t, "41-sdwan", "SD-WAN: выбор канала по политике", text, checks, script, \
        "Политика SD-WAN на R1 предпочитает MPLS-путь (10.0.12.2); при нарушении SLA трафик уходит на резервный " \
        "Internet-путь (10.0.13.2). BFD ускоряет обнаружение отказа соседа."


LABS = [srv6_lab, sdwan_lab]

EN = {
    "40-srv6": {"title": "SRv6: segment routing", "text": """**SRv6 (Segment Routing over IPv6).** Three routers form a line: R1 -- R2 -- R3. The data centre behind R3 is `2001:db8:dead::9`. Plain IPv6 routing already works -- a ping to the data centre succeeds directly. The task is to force traffic to the data centre through an explicit segment list: first via R2, then via R3.

Every router has an End SID (a loopback in the `2001:db8:aaaa::/48` block): R2 is `2001:db8:aaaa::2`, R3 is `2001:db8:aaaa::3`.

1. Open **Tools -> SD-WAN and SRv6** (`Ctrl+Shift+G`) and look at the SRv6 section. There are no policies yet.
2. On **R1** set a locator and an SRv6 policy that steers the prefix `2001:db8:dead::/64` through the segment list `2001:db8:aaaa::2` -> `2001:db8:aaaa::3`. In the CLI: `segment-routing srv6 locator 2001:db8:aaaa::1/128`, then `segment-routing srv6 policy TO_DC destination 2001:db8:dead::/64` and `segment-routing srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3`.
3. Ping `2001:db8:dead::9` from R1 and check the counters: R1 should steer the packets, R2 should run the End behavior, R3 should decapsulate (`show segment-routing srv6`).

How does SRv6 encapsulation differ from ordinary routing when the packet already reached the data centre?""",
                "checks": ["R1 steers data-centre traffic through the SRv6 segment list"]},
    "41-sdwan": {"title": "SD-WAN: policy-based path selection", "text": """**SD-WAN (policy-based path selection).** The office (R1) reaches the data centre `10.9.9.0/24` over two links: a fast **MPLS** link via R2 (next hop `10.0.12.2`) and a cheap **Internet** link via R3 (next hop `10.0.13.2`). Both links work, but R1 has no SD-WAN policy yet, so traffic just follows the plain routing table.

1. Open **Tools -> SD-WAN and SRv6** (`Ctrl+Shift+G`) and look at the SD-WAN section.
2. On **R1** create a policy for the prefix `10.9.9.0/24` with two paths: the primary is MPLS (`10.0.12.2`), the backup is Internet (`10.0.13.2`). Set an SLA loss bound (say 2%). In the CLI: `sdwan policy DC match 10.9.9.0/24`, `sdwan policy DC path 10.0.12.2 transport MPLS`, `sdwan policy DC path 10.0.12.2 sla loss 2 latency 150`, then the same for `10.0.13.2` (Internet).
3. Optionally turn on BFD toward the primary (`bfd neighbor 10.0.12.2`) so R1 notices a neighbour failure quickly and fails over.
4. Check `show sdwan policy`: traffic to the data centre should take MPLS (`*`), and move to Internet when the SLA is breached.

How does SLA-based path selection differ from an ordinary route metric?""",
                 "checks": ["R1 prefers MPLS and fails over to the backup on an SLA breach",
                            "R1 reaches the data centre over SD-WAN"]},
}
