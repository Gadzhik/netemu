# SD-WAN and SRv6

NetEmu can steer traffic by policy, not just by the routing table. Open
**Tools → SD-WAN and SRv6** (`Ctrl+Shift+G`) and pick a router.

## SD-WAN: policy- and SLA-based path selection

A branch router usually has several WAN uplinks — for example an MPLS circuit
and a broadband Internet tunnel. SD-WAN chooses which uplink a flow takes based
on the destination and on how healthy each path is.

A **policy** matches a destination prefix and lists **paths** in order of
preference. Each path is an on-link next hop (the far end of a WAN uplink) with:

* a **transport** label (MPLS, Internet, LTE — just a name for the table);
* a measured **loss** (%) and **latency** (ms);
* an **SLA** bound on loss and latency.

The router forwards on the first path whose measured loss **and** latency are
within its SLA. Raise a path's loss or latency past its SLA in the table and the
traffic fails over to the next path; the `★` marks the path currently in use.
When no path meets its SLA the first reachable path is used anyway (brown-out),
and when no policy matches, the normal routing table decides.

Add a policy (name + destination prefix), then add one path per uplink (its next
hop). Edit the loss / latency spin boxes to simulate a degrading link.

You can also configure it from the CLI — on a Cisco router:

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

`show sdwan policy` marks the active path with `*`. Every vendor has a native
dialect for it (see [Native CLI on every vendor](#native-cli-on-every-vendor)
below). This is policy-based
forwarding computed on the device, like the other overlays here — there is no
vManage controller or IPsec data plane.

## BFD: fast failure detection

A path fails over when it breaches its SLA, but a WAN neighbour can also simply
go away — and if an intermediate switch keeps the local port up, plain link state
never notices. **BFD** (Bidirectional Forwarding Detection) watches the neighbour
itself: when the next hop becomes unreachable, its path is withdrawn immediately,
even while the local interface stays up.

Turn BFD on for a path with the checkbox in the **BFD** column of the SD-WAN
table (▲ = neighbour reachable, ▼ = unreachable), or from the CLI (Cisco shown;
the other vendors are in [Native CLI on every vendor](#native-cli-on-every-vendor)):

```
configure terminal
bfd neighbor 10.0.12.2
end
show bfd neighbors
```

HSRP/VRRP can track a BFD session so the active router steps down when its
upstream fails:

```
interface gi0/0
 standby 1 track bfd 203.0.113.1 decrement 30
```

When the neighbour also runs BFD, the two ends exchange real **BFD control
packets** (UDP 3784) at their transmit interval and run the Down → Init → Up
state machine; the session drops when `multiplier` consecutive packets are
missed (the detection timer). You can watch those packets in simulation mode and
in a saved capture — Wireshark decodes them as BFD. When only the near end is
configured no session forms, so NetEmu falls back to the computed liveness above
and single-ended demos keep working.

## SRv6: segment routing over IPv6

SRv6 sends a packet through an explicit list of waypoints encoded in the packet
itself, instead of hop-by-hop shortest path. Each waypoint is a **segment ID**
(SID) — an IPv6 address owned by a router inside the SRv6 **locator** block
(typically a loopback, its *End* SID).

Set a **locator** (the IPv6 prefix your SIDs come from), then add a **policy**:

* a **destination prefix** to steer;
* an ordered **SID list** of waypoint End SIDs.

When a packet to that prefix leaves the ingress router, the router attaches a
Segment Routing Header (SRH) and sends it to the first SID. Each waypoint that
owns the active SID performs the *End* behavior — it advances to the next SID.
After the last segment the original destination is restored and the packet is
routed natively. The counters show how many packets were **steered** (ingress),
processed at an **endpoint** (a waypoint) and **decapsulated** (last segment).
The packet analyzer shows the SRH as a layer with the remaining segment list, and
a saved `.pcap` carries a real Segment Routing Header that Wireshark decodes.

The same thing from the CLI — on a Cisco router:

```
configure terminal
segment-routing srv6 locator 2001:db8:aaaa::1/128
segment-routing srv6 policy TO_DC destination 2001:db8:dead::/64
segment-routing srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3
end
show segment-routing srv6
```

The segment list is configured, not signalled — there is no IS-IS/BGP SID
advertisement, TI-LFA or flavor (PSP/USP/USD) and no uSID compression.

## Native CLI on every vendor

SD-WAN, SRv6 and BFD have a native CLI dialect on every router, switch **and
firewall** vendor, not only Cisco IOS. The three features configure the same
device model, so a project built on one vendor behaves identically on another;
only the command words differ.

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

View it with `display segment-routing ipv6`, `display sdwan policy`,
`display bfd session all`. VRRP tracking: `vrrp vrid 1 track bfd peer-ip 10.0.13.2 reduced 30`.

**Juniper Junos** (configuration mode, then `commit`):

```
set protocols srv6 locator 2001:db8:aaaa::/48
set protocols srv6 policy TO_DC destination 2001:db8:dead::/64
set protocols srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3
set protocols sdwan policy DC match 10.9.9.0/24
set protocols sdwan policy DC path 10.0.12.2 transport MPLS
set protocols sdwan policy DC path 10.0.12.2 sla loss 2 latency 150
set protocols bfd neighbor 10.0.12.2 minimum-interval 300 multiplier 3
```

View it with `show srv6`, `show sdwan policy`, `show bfd session`. VRRP tracking
is a `vrrp-group` statement: `... vrrp-group 1 track bfd-liveness 10.0.13.2 priority-cost 30`.

**Extreme EXOS** (flat commands):

```
configure srv6 locator 2001:db8:aaaa::/48
configure srv6 policy TO_DC destination 2001:db8:dead::/64
configure srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3
configure sdwan policy DC match 10.9.9.0/24
configure sdwan policy DC path 10.0.12.2 transport MPLS
configure sdwan policy DC path 10.0.12.2 sla loss 2 latency 150
configure bfd neighbor 10.0.12.2 interval 300 min-rx 300 multiplier 3
```

View it with `show srv6`, `show sdwan`, `show bfd`. VRRP tracking:
`configure vrrp vlan v12 vrid 1 track-bfd 10.0.13.2 reduce-priority 30`.

**MikroTik RouterOS** (menu paths):

```
/routing srv6 set locator=2001:db8:aaaa::/48
/routing srv6 policy add name=TO_DC dst=2001:db8:dead::/64 sids=2001:db8:aaaa::2,2001:db8:aaaa::3
/routing sdwan policy add name=DC match=10.9.9.0/24
/routing sdwan path add policy=DC nexthop=10.0.12.2 transport=MPLS sla-loss=2 sla-latency=150
/routing bfd session add peer-address=10.0.12.2 min-tx-interval=300 min-rx-interval=300 multiplier=3
```

View it with `print` under each menu (`/routing srv6 print`, `/routing sdwan policy
print`, `/routing bfd session print`). VRRP tracking:
`/interface vrrp set vr1 track-bfd=10.0.13.2 track-cost=30`.

**Cisco ASA** (`configure terminal`, IOS-style flat commands):

```
segment-routing srv6 locator 2001:db8:aaaa::/48
segment-routing srv6 policy TO_DC destination 2001:db8:dead::/64
segment-routing srv6 policy TO_DC segment-list 2001:db8:aaaa::2 2001:db8:aaaa::3
sdwan policy DC match 10.9.9.0/24
sdwan policy DC path 10.0.12.2 transport MPLS
sdwan policy DC path 10.0.13.2 sla loss 2 latency 150
bfd neighbor 10.0.12.2 interval 300 min_rx 300 multiplier 3
```

View it with `show segment-routing srv6`, `show sdwan policy`, `show bfd
neighbors`; it is also written into `show running-config`.

**FortiGate FortiOS** (`config` / `edit` / `set` / `next` / `end` tables):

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

View it with `show router srv6`, `show system sdwan-policy`, `show system
sdwan-path`, `show router bfd-neighbor`, or the whole `show`.

ASA and FortiGate configure VRRP through failover/clustering rather than a
tracked FHRP group, so VRRP-BFD tracking stays on the routing vendors.

See also: [VXLAN](vxlan.md), [multicast](multicast.md).
