# SD-WAN и SRv6

NetEmu умеет направлять трафик по политике, а не только по таблице
маршрутизации. Откройте **Инструменты → SD-WAN и SRv6** (`Ctrl+Shift+G`) и
выберите маршрутизатор.

## SD-WAN: выбор пути по политике и SLA

У филиального маршрутизатора обычно несколько WAN-аплинков — например канал
MPLS и широкополосный интернет-туннель. SD-WAN выбирает, через какой аплинк
пойдёт поток, исходя из назначения и из того, насколько «здоров» каждый путь.

**Политика** сопоставляет префикс назначения и перечисляет **пути** в порядке
предпочтения. Каждый путь — это соседний шлюз (дальний конец WAN-аплинка) с:

* меткой **транспорта** (MPLS, Internet, LTE — просто имя для таблицы);
* измеренными **потерями** (%) и **задержкой** (мс);
* порогом **SLA** по потерям и задержке.

Маршрутизатор отправляет трафик по первому пути, у которого и потери, и
задержка укладываются в его SLA. Увеличьте в таблице потери или задержку пути
сверх SLA — и трафик перейдёт на следующий путь; значком `★` отмечен путь,
который используется сейчас. Если ни один путь не укладывается в SLA,
используется первый доступный (режим brown-out), а если не подошла ни одна
политика — решает обычная таблица маршрутизации.

Добавьте политику (имя + префикс назначения), затем по одному пути на аплинк
(его шлюз). Меняйте значения потерь/задержки, чтобы смоделировать деградацию
канала.

Это же можно настроить из CLI — на маршрутизаторе Cisco:

```
configure terminal
sdwan policy DC match 10.9.9.0/24
sdwan policy DC path 10.0.12.2 transport MPLS
sdwan policy DC path 10.0.12.2 sla loss 2 latency 150
sdwan policy DC path 10.0.13.2 transport Internet
sdwan policy DC path 10.0.13.2 sla loss 2 latency 150
end
show sdwan policy
```

`show sdwan policy` отмечает активный путь знаком `*`. У каждого вендора есть
свой диалект (см. [Нативный CLI на каждом вендоре](#нативный-cli-на-каждом-вендоре)
ниже). Это выбор пути по
политике, вычисляемый на устройстве, как и другие оверлеи здесь: без контроллера
vManage и плоскости данных IPsec.

## BFD: быстрое обнаружение отказа

Путь переключается при нарушении SLA, но WAN-сосед может и просто пропасть — а
если промежуточный коммутатор держит локальный порт поднятым, обычное состояние
канала этого не заметит. **BFD** (Bidirectional Forwarding Detection) следит за
самим соседом: как только шлюз становится недоступен, его путь сразу исключается,
даже если локальный интерфейс остаётся поднятым.

Включите BFD для пути флажком в столбце **BFD** таблицы SD-WAN (▲ — сосед
доступен, ▼ — недоступен) или из CLI (показан Cisco; остальные вендоры — в
разделе [Нативный CLI на каждом вендоре](#нативный-cli-на-каждом-вендоре)):

```
configure terminal
bfd neighbor 10.0.12.2
end
show bfd neighbors
```

HSRP/VRRP может отслеживать BFD-сессию, чтобы активный маршрутизатор уступил при
отказе вышестоящего канала:

```
interface gi0/0
 standby 1 track bfd 203.0.113.1 decrement 30
```

Если BFD включён и на соседе, оба конца обмениваются настоящими **управляющими
пакетами BFD** (UDP 3784) со своим интервалом передачи и работают по конечному
автомату Down → Init → Up; сессия падает, когда подряд потеряно `multiplier`
пакетов (таймер обнаружения). Эти пакеты видны в режиме симуляции и в
сохранённом захвате — Wireshark разбирает их как BFD. Если BFD настроен только
на ближнем конце, сессия не поднимается, и NetEmu возвращается к вычисляемой
доступности выше, так что односторонние демонстрации продолжают работать.

## SRv6: сегментная маршрутизация по IPv6

SRv6 проводит пакет через явный список точек-ориентиров, закодированный в самом
пакете, а не по кратчайшему пути пошагово. Каждая точка — это **идентификатор
сегмента** (SID), IPv6-адрес маршрутизатора внутри блока **локатора** (обычно
loopback — его *End*-SID).

Задайте **локатор** (IPv6-префикс, из которого берутся ваши SID), затем
добавьте **политику**:

* **префикс назначения**, который нужно направить;
* упорядоченный **список SID** — End-SID точек-ориентиров.

Когда пакет к этому префиксу выходит из входного маршрутизатора, тот добавляет
заголовок Segment Routing (SRH) и отправляет пакет к первому SID. Каждая точка,
которой принадлежит активный SID, выполняет поведение *End* — переходит к
следующему SID. После последнего сегмента восстанавливается исходное назначение
и пакет маршрутизируется обычным образом. Счётчики показывают, сколько пакетов
было **направлено** (вход), обработано на **транзите** (точка-ориентир) и
**извлечено** (последний сегмент). В анализаторе пакетов SRH виден как уровень
с остатком списка сегментов, а в сохранённом `.pcap` записывается настоящий
заголовок Segment Routing, который разбирает Wireshark.

То же самое из CLI — на маршрутизаторе Cisco:

```
configure terminal
segment-routing srv6 locator 2001:db8:aaaa::1/128
segment-routing srv6 policy TO_DC destination 2001:db8:dead::/64
segment-routing srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3
end
show segment-routing srv6
```

Список сегментов задаётся вручную, а не сигнализируется: нет анонса SID через
IS-IS/BGP, TI-LFA, флейворов (PSP/USP/USD) и сжатия uSID.

## Нативный CLI на каждом вендоре

SD-WAN, SRv6 и BFD имеют нативный диалект CLI у каждого вендора
маршрутизаторов, коммутаторов **и межсетевых экранов**, а не только у Cisco IOS.
Все три функции настраивают одну и ту же модель устройства, поэтому проект,
собранный на одном вендоре, ведёт себя одинаково на другом — отличаются только
слова команд.

**Huawei VRP** (`system-view`):

```
segment-routing ipv6 locator 2001:db8:aaaa::/48
segment-routing ipv6 policy TO_DC destination 2001:db8:dead::/64
segment-routing ipv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3
sdwan policy DC match 10.9.9.0/24
sdwan policy DC path 10.0.12.2 transport MPLS
sdwan policy DC path 10.0.12.2 sla loss 2 latency 150
bfd session peer-ip 10.0.12.2 min-tx-interval 300 min-rx-interval 300 detect-multiplier 3
```

Просмотр: `display segment-routing ipv6`, `display sdwan policy`,
`display bfd session all`. Отслеживание в VRRP: `vrrp vrid 1 track bfd peer-ip 10.0.13.2 reduced 30`.

**Juniper Junos** (режим конфигурации, затем `commit`):

```
set protocols srv6 locator 2001:db8:aaaa::/48
set protocols srv6 policy TO_DC destination 2001:db8:dead::/64
set protocols srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3
set protocols sdwan policy DC match 10.9.9.0/24
set protocols sdwan policy DC path 10.0.12.2 transport MPLS
set protocols sdwan policy DC path 10.0.12.2 sla loss 2 latency 150
set protocols bfd neighbor 10.0.12.2 minimum-interval 300 multiplier 3
```

Просмотр: `show srv6`, `show sdwan policy`, `show bfd session`. Отслеживание —
оператор `vrrp-group`: `... vrrp-group 1 track bfd-liveness 10.0.13.2 priority-cost 30`.

**Extreme EXOS** (плоские команды):

```
configure srv6 locator 2001:db8:aaaa::/48
configure srv6 policy TO_DC destination 2001:db8:dead::/64
configure srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3
configure sdwan policy DC match 10.9.9.0/24
configure sdwan policy DC path 10.0.12.2 transport MPLS
configure sdwan policy DC path 10.0.12.2 sla loss 2 latency 150
configure bfd neighbor 10.0.12.2 interval 300 min-rx 300 multiplier 3
```

Просмотр: `show srv6`, `show sdwan`, `show bfd`. Отслеживание в VRRP:
`configure vrrp vlan v12 vrid 1 track-bfd 10.0.13.2 reduce-priority 30`.

**MikroTik RouterOS** (пути меню):

```
/routing srv6 set locator=2001:db8:aaaa::/48
/routing srv6 policy add name=TO_DC dst=2001:db8:dead::/64 sids=2001:db8:aaaa::2,2001:db8:aaaa::3
/routing sdwan policy add name=DC match=10.9.9.0/24
/routing sdwan path add policy=DC nexthop=10.0.12.2 transport=MPLS sla-loss=2 sla-latency=150
/routing bfd session add peer-address=10.0.12.2 min-tx-interval=300 min-rx-interval=300 multiplier=3
```

Просмотр — командой `print` в каждом меню (`/routing srv6 print`,
`/routing sdwan policy print`, `/routing bfd session print`). Отслеживание в VRRP:
`/interface vrrp set vr1 track-bfd=10.0.13.2 track-cost=30`.

**Cisco ASA** (`configure terminal`, плоские команды в стиле IOS):

```
segment-routing srv6 locator 2001:db8:aaaa::/48
segment-routing srv6 policy TO_DC destination 2001:db8:dead::/64
segment-routing srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3
sdwan policy DC match 10.9.9.0/24
sdwan policy DC path 10.0.12.2 transport MPLS
sdwan policy DC path 10.0.13.2 sla loss 2 latency 150
bfd neighbor 10.0.12.2 interval 300 min_rx 300 multiplier 3
```

Просмотр: `show segment-routing srv6`, `show sdwan policy`, `show bfd
neighbors`; команды также попадают в `show running-config`.

**FortiGate FortiOS** (таблицы `config` / `edit` / `set` / `next` / `end`):

```
config router srv6
    set locator 2001:db8:aaaa::/48
end
config router srv6-policy
    edit "TO_DC"
        set destination 2001:db8:dead::/64
        set segment-list "2001:db8:aaaa::2 2001:db8:aaaa::3"
    next
end
config system sdwan-policy
    edit "DC"
        set match 10.9.9.0/24
    next
end
config system sdwan-path
    edit "1"
        set policy "DC"
        set nexthop 10.0.12.2
        set transport MPLS
    next
    edit "2"
        set policy "DC"
        set nexthop 10.0.13.2
        set sla-loss 2
        set sla-latency 150
    next
end
config router bfd-neighbor
    edit "10.0.12.2"
        set min-tx 300
        set min-rx 300
        set multiplier 3
    next
end
```

Просмотр: `show router srv6`, `show system sdwan-policy`, `show system
sdwan-path`, `show router bfd-neighbor` или команда `show` целиком.

ASA и FortiGate реализуют резервирование через failover/кластеризацию, а не
через отслеживаемую FHRP-группу, поэтому отслеживание BFD в VRRP остаётся у
вендоров маршрутизаторов.

См. также: [VXLAN](vxlan.md), [multicast](multicast.md).
