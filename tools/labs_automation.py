"""Ready-made automation / NetOps labs (36-38).  Imported by make_labs.py.

36. Configuration rollback  -- running config is broken, startup is good; roll back.
37. Drift from golden        -- an unauthorized ACL drifted the running config; find and remove it.
38. Bulk configuration job   -- two routers miss the same default route; one job fixes both.
"""
from __future__ import annotations

from netemu.core.topology import Topology
from netemu.core.automation import set_golden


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


def _two_subnet_router():
    """R1 routing between PC1 (192.168.1.0/24) and PC2 (192.168.2.0/24)."""
    t = Topology()
    r = t.add_device("cisco-2911", "R1", 400, 150)
    p1 = t.add_device("pc", "PC1", 200, 350)
    p2 = t.add_device("pc", "PC2", 600, 350)
    t.connect(p1.nic, r.get_port("gi0/0"))
    t.connect(p2.nic, r.get_port("gi0/1"))
    _host(p1, "192.168.1.10/24", "192.168.1.1")
    _host(p2, "192.168.2.10/24", "192.168.2.1")
    _cli(r, "enable\nconfigure terminal\ninterface gi0/0\nip address 192.168.1.1 255.255.255.0\nno shutdown\n"
            "interface gi0/1\nip address 192.168.2.1 255.255.255.0\nno shutdown\nend")
    return t, r


def rollback_lab():
    t, r = _two_subnet_router()
    # save the good config (startup + a checkpoint), then a "bad edit" breaks gi0/1
    _cli(r, "enable\nwrite memory")
    _cli(r, "enable\nconfigure terminal\ninterface gi0/1\nshutdown\nend")
    text = """**Откат конфигурации.** Сеть работала: PC1 и PC2 видели друг друга через R1. Коллега «немного поправил» конфигурацию, и связь пропала. Рабочая конфигурация сохранена (startup-config и чекпойнт в архиве).

1. Откройте **«Инструменты → Автоматизация»** (`Ctrl+Shift+A`), вкладка **«Конфигурация»**. Выберите R1, сравните running с startup-config — увидите, что сломали.
2. Верните рабочую конфигурацию: откатите R1 к сохранённому состоянию. В панели — «Откатить к выбранному», либо в CLI: `configure replace nvram:startup-config`.
3. Убедитесь, что PC1 снова видит PC2.

Чем откат удобнее, чем вспоминать и вводить команды заново?"""
    checks = """ping PC1 192.168.2.10 | PC1 снова видит PC2
ping PC2 192.168.1.10 | PC2 снова видит PC1"""
    script = {"R1": "enable\nconfigure replace nvram:startup-config"}
    return t, "36-rollback", "Автоматизация: откат конфигурации", text, checks, script, \
        "Рабочая конфигурация сохранена в startup-config; откат (configure replace) восстанавливает её целиком."


def drift_lab():
    t, r = _two_subnet_router()
    set_golden(r)                       # the good config is the golden reference
    # an unauthorized change drifts the running config: an ACL that blocks PC1 -> PC2
    _cli(r, "enable\nconfigure terminal\nip access-list extended DRIFT\n"
            "deny ip 192.168.1.0 0.0.0.255 192.168.2.0 0.0.0.255\npermit ip any any\n"
            "interface gi0/0\nip access-group DRIFT in\nend")
    text = """**Дрейф от эталона.** Эталонная (golden) конфигурация R1 утверждена и сохранена. Но пользователи жалуются, что PC1 перестал видеть PC2 — кто-то внёс несанкционированную правку.

1. Откройте **«Инструменты → Автоматизация»** (`Ctrl+Shift+A`), вкладка **«Конфигурация»**, устройство R1. Нажмите **«Проверить дрейф от эталона»** — панель покажет, что в running появилось лишнего по сравнению с эталоном.
2. Это добавленный список доступа, который и блокирует трафик. Уберите его и вернитесь к эталону.
3. Убедитесь, что связь PC1 ↔ PC2 восстановлена.

Почему важно отслеживать дрейф конфигурации от эталона?"""
    checks = """ping PC1 192.168.2.10 | PC1 снова видит PC2
ping PC2 192.168.1.10 | Связь в обе стороны"""
    script = {"R1": "enable\nconfigure terminal\ninterface gi0/0\nno ip access-group DRIFT in\n"
                    "no ip access-list extended DRIFT\nend"}
    return t, "37-drift", "Автоматизация: дрейф от эталона", text, checks, script, \
        "Дрейф — это отличие running от golden; здесь лишний ACL, его нужно снять и удалить."


def bulk_job_lab():
    t = Topology()
    e = t.add_device("cisco-2911", "EDGE", 400, 60)
    sw = t.add_device("cisco-2960", "SW1", 400, 200)
    r1 = t.add_device("cisco-2911", "R1", 200, 320)
    r2 = t.add_device("cisco-2911", "R2", 600, 320)
    srv = t.add_device("server", "Server", 650, 60)
    p1 = t.add_device("pc", "PC1", 120, 460)
    p2 = t.add_device("pc", "PC2", 520, 460)
    t.connect(e.get_port("gi0/1"), sw.get_port("Fa0/24"))
    t.connect(r1.get_port("gi0/1"), sw.get_port("Fa0/1"))
    t.connect(r2.get_port("gi0/1"), sw.get_port("Fa0/2"))
    t.connect(e.get_port("gi0/0"), srv.nic)
    t.connect(p1.nic, r1.get_port("gi0/0"))
    t.connect(p2.nic, r2.get_port("gi0/0"))
    _host(srv, "203.0.113.9/24", "203.0.113.1")
    _host(p1, "192.168.1.10/24", "192.168.1.1")
    _host(p2, "192.168.2.10/24", "192.168.2.1")
    _cli(e, "enable\nconfigure terminal\ninterface gi0/1\nip address 10.0.0.1 255.255.255.0\nno shutdown\n"
            "interface gi0/0\nip address 203.0.113.1 255.255.255.0\nno shutdown\nexit\n"
            "ip route 192.168.1.0 255.255.255.0 10.0.0.11\nip route 192.168.2.0 255.255.255.0 10.0.0.12\nend")
    _cli(r1, "enable\nconfigure terminal\ninterface gi0/1\nip address 10.0.0.11 255.255.255.0\nno shutdown\n"
             "interface gi0/0\nip address 192.168.1.1 255.255.255.0\nno shutdown\nend")
    _cli(r2, "enable\nconfigure terminal\ninterface gi0/1\nip address 10.0.0.12 255.255.255.0\nno shutdown\n"
             "interface gi0/0\nip address 192.168.2.1 255.255.255.0\nno shutdown\nend")
    text = """**Массовая настройка одним заданием.** Два филиальных маршрутизатора R1 и R2 подключены к пограничному EDGE (сеть 10.0.0.0/24), за которым сервер 203.0.113.9. На R1 и R2 нет маршрута по умолчанию, поэтому PC1 и PC2 не видят сервер. Настраивать каждый вручную — лишний труд; раскатаем одну настройку сразу на оба.

1. Откройте **«Инструменты → Автоматизация»** (`Ctrl+Shift+A`), вкладка **«Задания»**.
2. Цели: `R1, R2` (или `category:router` — EDGE уже настроен, лишний маршрут ему не помешает). Шаблон одной строкой: `ip route 0.0.0.0 0.0.0.0 10.0.0.1` (с нужными `enable`/`configure terminal`/`end`).
3. Нажмите **«Dry-run»** — посмотрите, что бы изменилось, ничего не трогая. Затем **«Применить»**.
4. Проверьте, что PC1 и PC2 видят сервер 203.0.113.9.

Почему dry-run важен перед раскаткой на реальную сеть?"""
    checks = """ping PC1 203.0.113.9 | PC1 видит сервер через EDGE
ping PC2 203.0.113.9 | PC2 видит сервер через EDGE"""
    route = "enable\nconfigure terminal\nip route 0.0.0.0 0.0.0.0 10.0.0.1\nend"
    script = {"R1": route, "R2": route}
    return t, "38-bulk-job", "Автоматизация: массовая настройка заданием", text, checks, script, \
        "Один шаблон `ip route 0.0.0.0 0.0.0.0 10.0.0.1` раскатывается на R1 и R2 одним заданием; dry-run показывает результат заранее."


LABS = [rollback_lab, drift_lab, bulk_job_lab]

EN = {
    "36-rollback": {"title": "Automation: configuration rollback", "text": """**Configuration rollback.** The network worked: PC1 and PC2 could reach each other through R1. A colleague "tweaked" the configuration and connectivity is gone. The working configuration is saved (startup-config and a checkpoint in the archive).

1. Open **Tools → Automation** (`Ctrl+Shift+A`), the **Configuration** tab. Select R1 and compare running with startup-config to see what broke.
2. Restore the working configuration: roll R1 back to the saved state. In the panel use "Roll back to selected", or in the CLI: `configure replace nvram:startup-config`.
3. Check that PC1 can reach PC2 again.

How is a rollback easier than recalling and retyping the commands?""",
                    "checks": ["PC1 reaches PC2 again", "PC2 reaches PC1 again"]},
    "37-drift": {"title": "Automation: drift from golden", "text": """**Drift from golden.** R1's golden (reference) configuration is approved and saved. But users report that PC1 can no longer reach PC2 -- someone made an unauthorized change.

1. Open **Tools → Automation** (`Ctrl+Shift+A`), the **Configuration** tab, device R1. Click **"Check drift from golden"** -- the panel shows what the running config has that the golden one does not.
2. It is an added access list that blocks the traffic. Remove it and return to the golden config.
3. Check that PC1 <-> PC2 connectivity is restored.

Why does it matter to track configuration drift from a golden baseline?""",
                 "checks": ["PC1 reaches PC2 again", "Connectivity both ways"]},
    "38-bulk-job": {"title": "Automation: bulk configuration with a job", "text": """**Bulk configuration with one job.** Two branch routers R1 and R2 connect to the EDGE router (the 10.0.0.0/24 network) behind which sits server 203.0.113.9. R1 and R2 have no default route, so PC1 and PC2 cannot reach the server. Configuring each by hand is wasted effort; roll one setting out to both at once.

1. Open **Tools → Automation** (`Ctrl+Shift+A`), the **Jobs** tab.
2. Targets: `R1, R2` (or `category:router` -- EDGE is already configured and an extra route does no harm). One-line template: `ip route 0.0.0.0 0.0.0.0 10.0.0.1` (with the needed `enable`/`configure terminal`/`end`).
3. Click **"Dry-run"** to preview what would change without touching anything. Then **"Apply"**.
4. Check that PC1 and PC2 can reach server 203.0.113.9.

Why is a dry-run important before rolling out to a real network?""",
                    "checks": ["PC1 reaches the server through EDGE", "PC2 reaches the server through EDGE"]},
}
