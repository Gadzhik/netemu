# Multicast: IGMP, snooping and PIM

**Multicast** sends one stream of data to a group of receivers at once -- without copying it separately for each (unicast) and without flooding the whole network (broadcast). IPTV, market-data feeds, video conferencing and device discovery all work this way. Receivers subscribe to a group, and the network delivers copies only where there are subscribers.

Groups live in **224.0.0.0/4** (224.0.0.0 - 239.255.255.255). The 224.0.0.0/24 range is reserved, "link-local" (for example 224.0.0.5 = all OSPF routers). Application groups usually come from 239.0.0.0/8 (the administratively scoped range). Each IPv4 group maps to the MAC address 01:00:5e + the low 23 bits of the address (RFC 1112).

Open "Tools -> Multicast" (`Ctrl+Shift+U`). The panel is vendor neutral: any host can join a group, and any router can be made a multicast router.

## IGMP: joining a group

**IGMP** (Internet Group Management Protocol) is how a host tells the network it wants a group's traffic. When you press **Join**, the host adds the group to its membership and sends an **IGMP report**. **Leave** sends a leave. The membership table shows who joined which groups and how many packets they received.

## IGMP snooping on the switch

Without help, a switch floods a multicast frame to every port in the VLAN, like broadcast -- the traffic reaches hosts that do not want it. **IGMP snooping** fixes this: the switch listens in on IGMP reports and remembers which port has a subscriber for a group. Group frames then go only to member ports (and toward the router), not everywhere.

In NetEmu snooping is on by default (`switch.igmp_snooping`). The state table shows which ports the switch counts as members of each group. Turn snooping off and the switch floods the group to the whole VLAN again -- a clear before/after.

Link-local groups 224.0.0.x are always flooded to every port (snooping must not restrict them), or protocols like OSPF would break.

## PIM: routing multicast between segments

To reach subscribers in a **different** subnet you need a multicast router. **PIM** (Protocol Independent Multicast) builds a distribution tree from the source to the subscribers. The router learns from IGMP reports which of its interfaces have group members and replicates the incoming stream onto those interfaces (the outgoing-interface list, oif-list), never back toward where the packet came from.

In the panel pick a router and tick **"IP multicast-routing (PIM)"** -- or set the same in the CLI (below). A stream from one subnet then reaches subscribers in another, and the state table fills with multicast-routing entries.

## Cisco commands

```
enable
configure terminal
ip multicast-routing
interface GigabitEthernet0/0
 ip address 10.0.1.1 255.255.255.0
 no shutdown
 ip pim sparse-mode
 exit
interface GigabitEthernet0/1
 ip address 10.0.2.1 255.255.255.0
 no shutdown
 ip pim sparse-mode
 exit
end
```

Inspect the state:

```
show ip mroute
show ip igmp groups
```

## IPv6 multicast (MLD and PIM6)

IPv6 multicast works the same way with MLD (Multicast Listener Discovery) in place of IGMP:

- a host joins an IPv6 group (for example `ff0e::1234`) and announces it with an **MLD report**;
- the switch does **MLD snooping** and hands the group only to the ports that reported it (link-local groups such as `ff02::` always flood, which keeps NDP working);
- the router forwards IPv6 multicast between segments once `ipv6 multicast-routing` is on, learning the outgoing interfaces from the MLD reports (PIM6-style, computed like IGMP/PIM).

Enable it on the router with `ipv6 multicast-routing`. In the Multicast panel an IPv6 group address (one containing `:`) is handled through MLD automatically.

## The ready-made lab

Lab **39 "Multicast: routing group traffic"** puts this together: a source streams to `239.1.1.10`, two receivers sit on another segment behind a router, and the task is to turn on multicast routing so one copy of the stream reaches both receivers.

## Model limitations

- The distribution tree and the outgoing-interface list are computed from IGMP membership directly (as STP is computed centrally). PIM messages between routers (join/prune, RP election, SPT switchover) are not sent as packets -- the result is modelled: sparse mode routing "to where the members are".
- `ip pim sparse-mode` on interfaces is accepted and shows the correct workflow, but in the model forwarding relies on IGMP membership rather than an explicit PIM interface.
- The RPF check is simplified: the router simply does not send a copy back out the incoming interface.
- Snooping learns member ports from IGMP reports; IGMP queries (the querier) and membership-expiry timers are not modelled -- leaving a group happens on an explicit leave.
