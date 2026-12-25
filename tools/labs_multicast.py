"""Ready-made multicast lab (39).  Imported by make_labs.py.

39. IP multicast routing -- a video stream from SRC must reach two receivers on
    another segment; enable multicast routing on the router so it forwards the group.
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


def multicast_lab():
    t = Topology()
    r = t.add_device("cisco-2911", "R1", 400, 120)
    sw = t.add_device("cisco-2960", "SW1", 400, 300)
    src = t.add_device("pc", "SRC", 180, 120)
    rx1 = t.add_device("pc", "RX1", 300, 460)
    rx2 = t.add_device("pc", "RX2", 520, 460)
    t.connect(src.nic, r.get_port("gi0/0"))
    t.connect(r.get_port("gi0/1"), sw.get_port("Fa0/24"))
    t.connect(rx1.nic, sw.get_port("Fa0/1"))
    t.connect(rx2.nic, sw.get_port("Fa0/2"))
    _host(src, "10.0.1.10/24", "10.0.1.1")
    _host(rx1, "10.0.2.11/24", "10.0.2.1")
    _host(rx2, "10.0.2.12/24", "10.0.2.1")
    _cli(r, "enable\nconfigure terminal\ninterface gi0/0\nip address 10.0.1.1 255.255.255.0\nno shutdown\n"
            "interface gi0/1\nip address 10.0.2.1 255.255.255.0\nno shutdown\nend")
    text = """**Маршрутизация multicast.** Сервер SRC (10.0.1.10) раздаёт видеопоток на группу 239.1.1.10. Приёмники RX1 и RX2 находятся в другом сегменте (10.0.2.0/24) за маршрутизатором R1. Обычный (unicast) обмен между сегментами настроен, но поток до приёмников не доходит: по умолчанию R1 не пересылает multicast.

1. Откройте **«Инструменты → Multicast»** (`Ctrl+Shift+U`) и посмотрите, что приёмники вступают в группу (IGMP), но на R1 нет маршрутов multicast.
2. Включите на R1 маршрутизацию multicast: в CLI `configure terminal` → `ip multicast-routing`, на обоих интерфейсах — `ip pim sparse-dense-mode`. Либо включите маршрутизацию multicast в панели Multicast.
3. Запустите поток с SRC на 239.1.1.10 и убедитесь, что оба приёмника его получают. Коммутатор SW1 за счёт IGMP snooping отдаёт поток только подписанным портам.

Почему одна копия потока от R1 доходит до обоих приёмников, а не по копии на каждого?"""
    checks = """mcast SRC 239.1.1.10 RX1 | RX1 получает поток группы 239.1.1.10
mcast SRC 239.1.1.10 RX2 | RX2 получает тот же поток"""
    script = {"R1": "enable\nconfigure terminal\nip multicast-routing\n"
                    "interface gi0/0\nip pim sparse-dense-mode\n"
                    "interface gi0/1\nip pim sparse-dense-mode\nend"}
    return t, "39-multicast", "Multicast: маршрутизация групп", text, checks, script, \
        "R1 по умолчанию не пересылает multicast; команда ip multicast-routing включает это, и R1 раздаёт поток группы в сегмент приёмников."


LABS = [multicast_lab]

EN = {
    "39-multicast": {"title": "Multicast: routing group traffic", "text": """**Multicast routing.** The SRC server (10.0.1.10) streams video to group 239.1.1.10. The receivers RX1 and RX2 sit on another segment (10.0.2.0/24) behind router R1. Ordinary (unicast) connectivity between the segments is configured, but the stream never reaches the receivers: by default R1 does not forward multicast.

1. Open **Tools -> Multicast** (`Ctrl+Shift+U`) and see that the receivers join the group (IGMP) but R1 has no multicast routes.
2. Turn on multicast routing on R1: in the CLI `configure terminal` -> `ip multicast-routing`, and on both interfaces `ip pim sparse-dense-mode`. Or toggle multicast routing in the Multicast panel.
3. Start the stream from SRC to 239.1.1.10 and check that both receivers get it. Thanks to IGMP snooping, switch SW1 hands the stream only to the subscribed ports.

Why does a single copy of the stream from R1 reach both receivers instead of one copy per receiver?""",
                     "checks": ["RX1 receives the 239.1.1.10 group stream", "RX2 receives the same stream"]},
}
