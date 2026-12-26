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

This is policy-based forwarding computed on the device, like the other overlays
here — there is no vManage controller, BFD probing or IPsec data plane.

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
The packet analyzer shows the SRH as a layer with the remaining segment list.

The segment list is configured, not signalled — there is no IS-IS/BGP SID
advertisement, TI-LFA or flavor (PSP/USP/USD) and no uSID compression.

See also: [VXLAN](vxlan.md), [multicast](multicast.md).
