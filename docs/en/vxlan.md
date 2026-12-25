# VXLAN: an L2 overlay over L3

**VXLAN** (Virtual eXtensible LAN) stretches a single L2 segment (a VLAN) across a routed IP network. Two hosts in different data centres or racks, with only an L3 core between them, talk as if they were on one switch and one subnet. It is the foundation of modern data-centre networks: it lets virtual machines move between sites without changing addresses, and it lifts the 4094-VLAN limit (the VNI is 24 bits -- over 16 million segments).

The idea is simple: a tunnel endpoint, the **VTEP** (VXLAN Tunnel EndPoint), takes an ordinary Ethernet frame, wraps it in a VXLAN header carrying a segment number **VNI**, then in UDP (port 4789) and IP, and sends it over the L3 network to another VTEP. That VTEP unwraps the frame and hands it to its local segment. The network between the VTEPs (the **underlay**) is ordinary routed IP; the stretched L2 on top is the **overlay**.

Open "Tools -> VXLAN" (`Ctrl+Shift+X`). The panel is vendor neutral: any switch can be a VTEP.

## Configuring a VTEP

1. Bring up the **underlay**: connect the switches over L3 (for example SVIs in a service VLAN with addresses from 10.0.0.0/24) and enable routing so the VTEPs can reach each other by IP.
2. In the panel pick a switch and set its **VTEP source IP** -- its underlay address (typically a loopback or an SVI address).
3. Add a **VNI -> VLAN** mapping and a list of **peers** -- the IP addresses of the other VTEPs. This is *ingress replication*: broadcast and unknown traffic is copied to every peer in the list.
4. Repeat on the other VTEPs, listing each other as peers and using the same VNI for the shared segment.

Hosts in the VLAN bound to the VNI are then in one L2 domain, even with an L3 core physically between them: ARP and ping cross the overlay.

## Flood-and-learn

NetEmu models the classic **flood-and-learn** mode (no control protocol):

- broadcast, multicast and unknown-MAC frames are copied to every peer (ingress replication);
- on receiving an encapsulated frame, a VTEP remembers the "inner MAC -> remote VTEP" binding; later unicast to that MAC goes only to the right peer, not to all.

The panel's "learned remote MACs" table shows which MACs were learned behind which remote VTEP.

## EVPN: the control plane

Flood-and-learn floods broadcast across the whole overlay, and MACs are learned only from traffic. **EVPN** (Ethernet VPN) adds a *control plane*: VTEPs exchange who sits behind them up front, without waiting for traffic. Tick **EVPN** on each VTEP in the panel.

What it gives you in NetEmu:
- **MAC/IP advertisement** (like EVPN type-2): on learning a local MAC and its IP (from ARP), a VTEP immediately tells its peers. Their remote-MAC tables fill without flooding -- unicast to a remote host goes straight to the right VTEP.
- **ARP suppression**: if a VTEP already knows the requested host's IP, it answers the ARP request locally, so the request is not flooded across the overlay. This noticeably cuts broadcast noise in large L2 domains.

## Cisco commands (NX-OS style)

A VTEP can also be configured from the switch CLI, in NX-OS syntax:

```switch
enable
configure terminal
interface loopback0
 ip address 10.0.0.1 255.255.255.255
 exit
vlan 10
 vn-segment 5000
 exit
interface nve1
 source-interface loopback0
 host-reachability protocol bgp
 member vni 5000
  ingress-replication protocol static
   peer-ip 10.0.0.2
 exit
end
```

`vn-segment` binds a VLAN to a VNI; `source-interface` sets the VTEP address (from the named interface); `host-reachability protocol bgp` turns on EVPN; `peer-ip` lists the remote VTEPs. Inspect the state with `show nve peers` and `show nve vni`.

## Model limitations

- EVPN is modelled in a simplified way: MAC/IP advertisements pass between VTEPs directly (computed, like STP), not as real BGP updates in the l2vpn evpn family. Type-3/type-5 routes, the distributed anycast gateway and routing between different VNIs are not implemented.
- The VTEP lives on a switch (as in real life, on an L3 switch). It can be configured from the panel or the CLI; both edit the same model.
- The VXLAN header carries the VNI and the inner frame; the UDP port is 4789; extra fields (flags, reserved bits) are not modelled.
- Routing between different VNIs (an overlay L3 gateway) is not implemented -- VXLAN here stretches a single L2 segment.
