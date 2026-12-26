"""Layer-2 devices: hub and learning switch."""
from __future__ import annotations

from dataclasses import dataclass, replace

from ..addresses import MacAddress
from ..packets import EthernetFrame
from ..port import Port
from .base import Device
from .router import Router

MAC_AGING_MS = 300_000.0  # 300 s, the common default on Cisco/Huawei/Juniper


class Hub(Device):
    category = "hub"
    model = "Hub-PT"
    default_hostname = "Hub"

    def __init__(self, engine, name, device_id=None, ports: int = 8):
        super().__init__(engine, name, device_id)
        for i in range(ports):
            self.add_port(f"Port{i}", f"Port{i}")

    def receive(self, frame: EthernetFrame, port: Port) -> None:
        for p in self.ports.values():
            if p is not port and p.is_up:
                p.send(frame)


@dataclass(frozen=True)
class LacpPdu:
    protocol: str            # LACP | PAgP
    mode: str
    group: int

    @property
    def label(self) -> str:
        return self.protocol

    def layer_lines(self) -> list[str]:
        return [f"Protocol: {self.protocol}", f"Mode: {self.mode}", f"Channel group: {self.group}",
                "Actor state: Activity, Aggregation, Synchronization" if self.mode in ("active", "desirable", "on")
                else "Actor state: Aggregation (passive)"]


@dataclass
class MacEntry:
    mac: MacAddress
    port: Port
    learned_at: float
    vlan: int = 1


class Switch(Router):
    """Learning 802.1Q switch; with VLAN interfaces (SVIs) it routes like a router (L3 switch)."""

    category = "switch"

    def __init__(self, engine, name, device_id=None):
        super().__init__(engine, name, device_id)
        # None: vendor default (Cisco "ip routing" and EXOS "enable ipforwarding" are off by default)
        self.dhcp_snooping: dict = {"enabled": False, "vlans": []}
        self.snoop_bindings: dict = {}           # mac -> {ip, vlan, port, lease}
        self.ip_routing: bool | None = None
        self.default_gateway = None              # Cisco "ip default-gateway" (used while not routing)
        self.mac_table: dict[tuple[int, MacAddress], MacEntry] = {}
        self.aging = MAC_AGING_MS
        self.vlans: dict[int, str] = {1: "default"}   # VLAN database: id -> name
        # RouterOS bridge: VLAN tags are ignored until vlan-filtering is enabled
        self.vlan_filtering = True
        self.bridge_vlans: list[dict] = []   # RouterOS /interface bridge vlan table
        self.igmp_snooping = True            # restrict multicast to members (default on, like real switches)
        # IGMP snooping table: (vlan, group MacAddress) -> set of member Ports
        self.mcast_snoop: dict[tuple[int, MacAddress], set] = {}
        # VXLAN VTEP: vni -> {"vlan": vid, "peers": [IPv4Address, ...]}
        self.vxlan: dict[int, dict] = {}
        self.vtep_src = None                 # local VTEP source IP (IPv4Address)
        self.vxlan_remote: dict = {}         # (vni, inner MacAddress) -> remote VTEP IP (flood-and-learn)
        self.evpn = False                    # EVPN control plane: advertise MAC/IP instead of flooding
        self.evpn_local: dict = {}           # (vni, MacAddress) -> local host IP (advertised to peers), type-2
        self.evpn_arp: dict = {}             # (vni, IPv4Address) -> MacAddress (remote, for ARP suppression)
        self.evpn_imet: dict = {}            # vni -> set(peer vtep IP): type-3 inclusive-multicast membership
        self.evpn_type5: dict = {}           # prefix str -> remote vtep IP: type-5 IP-prefix routes
        # Distributed anycast gateway: same SVI IP + MAC on every leaf, so a host's default
        # gateway is always the local VTEP (symmetric/asymmetric IRB between stretched VNIs).
        self.anycast_gw: dict = {}           # vlan -> "a.b.c.d/len" (the shared gateway address)
        self.anycast_mac = "0000.0c9f.f001"  # shared anycast gateway MAC (all leaves identical)
        from .stp import Stp
        self.stp = Stp(self)
        from ..packets import VXLAN_PORT
        self.bind_udp(VXLAN_PORT, self._vxlan_receive)

    # -- VLAN database ---------------------------------------------------------
    def add_vlan(self, vid: int, name: str | None = None) -> None:
        if vid not in self.vlans or name:
            self.vlans[vid] = name or f"VLAN{vid:04d}"

    def remove_vlan(self, vid: int) -> None:
        if vid != 1:
            self.vlans.pop(vid, None)
            for key in [k for k in self.mac_table if k[0] == vid]:
                del self.mac_table[key]

    def vlan_ports(self, vid: int) -> list[Port]:
        return [p for p in self.l2_ports() if p.vlan_out(vid)[0]]

    def l2_ports(self) -> list[Port]:
        """Ports switching sees: physical ports outside bundles, plus the bundles themselves."""
        out = []
        for p in self.physical_ports():
            if p.channel_group is not None and self.channel_for_group(p.channel_group) is not None:
                continue
            out.append(p)
        return out + self.channels()

    # -- layer 3 -----------------------------------------------------------------------
    @property
    def ip_forwarding(self) -> bool:
        if self.ip_routing is not None:
            return self.ip_routing
        return self.vendor in ("huawei", "juniper", "mikrotik")      # EXOS: "enable ipforwarding"

    def svi_line_up(self, svi) -> bool:
        if not self.vlan_filtering:
            return any(p.is_up for p in self.physical_ports())
        if svi.vlan not in self.vlans:
            return False
        if svi.vlan in self.anycast_gw and self.vtep_src is not None \
                and self._vni_for_vlan(svi.vlan)[1] is not None:
            return any(p.is_up for p in self.physical_ports())   # VNI members live over the VXLAN underlay
        return any(p.is_up and self.forwarding(p) and p.vlan_out(svi.vlan)[0] for p in self.l2_ports())

    def svi_send(self, svi, frame: EthernetFrame) -> bool:
        vlan = svi.vlan if self.vlan_filtering else (frame.vlan or 1)
        entry = None if frame.dst.is_broadcast or frame.dst.is_multicast else self.lookup(frame.dst, vlan)
        targets = [entry.port] if entry is not None else self.l2_ports()
        sent = False
        for p in targets:
            if not p.is_up or not self.forwarding(p):
                continue
            if not self.vlan_filtering:
                sent = p.send(replace(frame, vlan=None if svi.vlan == 1 else svi.vlan)) or sent
                continue
            member, tag = p.vlan_out(vlan)
            if member:
                sent = p.send(replace(frame, vlan=tag)) or sent
        if self.vxlan and self._vni_for_vlan(vlan)[1] is not None:
            self._vxlan_egress(frame, vlan, routed=True)  # routed frame into a VNI: reach remote VTEPs too
            sent = True
        return sent

    def _to_l3(self, frame: EthernetFrame, vlan: int) -> bool:
        """Hand a frame to the routing engine when it is for one of our VLAN interfaces.

        Returns True when the frame was addressed to us (unicast) and must not be switched further."""
        svi = self.svi_for_vlan(vlan)
        if svi is None or not svi.is_up:
            return False
        if frame.dst == svi.mac or (self.fhrp.groups and not frame.dst.is_multicast and frame.dst in self.fhrp.macs()):
            self.handle_l3_frame(replace(frame, vlan=None), svi)
            return True
        if frame.dst.is_broadcast or frame.dst.is_multicast:
            self.handle_l3_frame(replace(frame, dst=frame.dst, vlan=None), svi)
        return False

    def route_lookup(self, dst):
        res = super().route_lookup(dst)
        if res is None and not self.ip_forwarding and self.default_gateway is not None:
            gw = super().route_lookup(self.default_gateway)
            if gw is not None:
                return gw[0], self.default_gateway
        return res

    def forwarding(self, port: Port) -> bool:
        """False while STP keeps the port blocking/listening/learning."""
        return self.stp.forwarding(port)

    # -- forwarding ------------------------------------------------------------
    def receive(self, frame: EthernetFrame, port: Port) -> None:
        from .stp import BPDU_MAC
        if frame.dst == BPDU_MAC:
            from ..security.l2attack import bpdu_guard_trips, on_bpdu
            if bpdu_guard_trips(self, port):
                return                                 # BPDU Guard / Root Guard
            on_bpdu(self, frame, port)                 # a superior BPDU from an end port: STP root takeover
            if self.stp.enabled:
                return                                 # BPDUs are consumed by the STP process
        if frame.ethertype == "LACP":
            return                                     # LACP/PAgP negotiation frames stop here
        if port.dot1x and not port.dot1x_ok:              # 802.1X: only EAPOL until authorized
            if frame.ethertype == "EAPOL":
                from ..services.aaa import dot1x_receive
                dot1x_receive(self, frame, port)
            else:
                port.drops += 1
            return
        if port.channel_group is not None:
            po = self.channel_for_group(port.channel_group)
            if po is not None:
                if not po.member_bundled(port):
                    port.drops += 1                    # suspended member: no forwarding
                    return
                port = po
        if not self.forwarding(port):
            return
        if not self.vlan_filtering:
            self._transparent(frame, port)
            return
        vlan = port.vlan_in(frame)
        if vlan is None or vlan not in self.vlans:
            port.drops += 1
            return
        from ..packets import ETH_ARP
        if frame.ethertype == ETH_ARP:
            from ..security.l2attack import dai_blocks
            if dai_blocks(self, frame.payload, port, vlan):
                return
        if port.psec is not None and not self._port_security(frame, port):
            return
        if self.dhcp_snooping["enabled"] and not self._dhcp_snoop(frame, port, vlan):
            return
        if self.dhcp_snooping["enabled"] and self.dhcp_snooping.get("option82", True):
            frame = self._insert_option82(frame, port, vlan)
        now = self.engine.now
        if not frame.src.is_broadcast:
            self.mac_table[(vlan, frame.src)] = MacEntry(frame.src, port, now, vlan)
        if self._igmp_snoop(frame, port, vlan):
            if self.svis():
                self._to_l3(frame, vlan)         # let an L3 switch / SVI also see the report
            return
        if self.svis() and self._to_l3(frame, vlan):
            return
        mtargets = self._mcast_targets(frame, port, vlan)
        if mtargets is not None:
            targets = mtargets
        else:
            entry = None if frame.dst.is_broadcast else self.lookup(frame.dst, vlan)
            targets = [entry.port] if entry is not None else self.l2_ports()
        for p in targets:
            if p is port or not p.is_up or not self.forwarding(p):
                continue
            member, tag = p.vlan_out(vlan)
            if member:
                out = frame
                if p.qos_out and p.qos_out in self.qos:
                    out = self._switch_qos(frame, p)
                    if out is None:
                        continue
                p.send(out if out.vlan == tag else replace(out, vlan=tag))
        if self.vxlan:
            self._vxlan_egress(frame, vlan)

    # -- IGMP snooping -----------------------------------------------------------------------
    def _mrouter_ports(self, vlan: int) -> list:
        """Ports that lead toward a multicast router (the querier); members get a copy too."""
        out = []
        for p in self.l2_ports():
            peer = p.peer
            dev = peer.device if peer is not None else None
            routes_mcast = getattr(dev, "mcast_routing", False) or getattr(dev, "mcast_routing6", False)
            if dev is not None and routes_mcast and p.vlan_out(vlan)[0]:
                out.append(p)
        return out

    def _snoop_membership(self, frame):
        """(group MacAddress, join?) from an IGMP (IPv4) or MLD (IPv6) report/leave, else None."""
        if frame.ethertype == "IPv4":
            from ..packets import PROTO_IGMP, IPv4Packet, IgmpPacket
            from ..addresses import multicast_mac
            pkt = frame.payload
            if not isinstance(pkt, IPv4Packet) or pkt.protocol != PROTO_IGMP:
                return None
            igmp = pkt.payload
            if not isinstance(igmp, IgmpPacket) or igmp.group is None or igmp.kind == "query":
                return None
            return multicast_mac(igmp.group), igmp.kind == "report"
        if frame.ethertype == "IPv6":
            from ..stack.ipv6 import Icmp6Packet, IPv6Packet, MLD_DONE, MLD_REPORT, mcast_mac
            pkt = frame.payload
            if not isinstance(pkt, IPv6Packet):
                return None
            m = pkt.payload
            if not isinstance(m, Icmp6Packet) or m.type not in (MLD_REPORT, MLD_DONE) or m.target is None:
                return None
            return mcast_mac(m.target), m.type == MLD_REPORT
        return None

    def _igmp_snoop(self, frame, port, vlan) -> bool:
        """Learn/forget a member port from an IGMP/MLD report/leave. Returns True when consumed."""
        if not self.igmp_snooping:
            return False
        info = self._snoop_membership(frame)
        if info is None:
            return False
        group_mac, joining = info
        key = (vlan, group_mac)
        members = self.mcast_snoop.setdefault(key, set())
        if joining:
            members.add(port)
        else:
            members.discard(port)
            if not members:
                self.mcast_snoop.pop(key, None)
        for p in self._mrouter_ports(vlan):            # the querier must hear memberships
            if p is not port and p.is_up and self.forwarding(p):
                member, tag = p.vlan_out(vlan)
                if member:
                    p.send(frame if frame.vlan == tag else replace(frame, vlan=tag))
        for p in self._mrouter_ports(vlan):            # the querier must hear memberships
            if p is not port and p.is_up and self.forwarding(p):
                member, tag = p.vlan_out(vlan)
                if member:
                    p.send(frame if frame.vlan == tag else replace(frame, vlan=tag))
        return True

    def _mcast_targets(self, frame, port, vlan):
        """For a multicast data frame with snooping on, the member + mrouter ports; else None."""
        if not self.igmp_snooping or not frame.dst.is_multicast:
            return None
        if (frame.dst.value >> 24) == 0x01005E and (frame.dst.value & 0xFFFFFF) < 0x100:
            return None                                # 224.0.0.x link-local control: always flood
        members = self.mcast_snoop.get((vlan, frame.dst))
        if not members:
            return None                                # unknown group: flood (standard behaviour)
        targets = set(members) | set(self._mrouter_ports(vlan))
        return [p for p in targets if p in self.l2_ports()]

    # -- VXLAN VTEP (overlay L2 over L3) -----------------------------------------------------
    def _vni_for_vlan(self, vlan):
        for vni, cfg in self.vxlan.items():
            if cfg.get("vlan") == vlan:
                return vni, cfg
        return None, None

    def _vxlan_egress(self, frame, vlan, routed=False) -> None:
        """Tunnel a bridged frame to the remote VTEPs that share its VNI (ingress replication).

        *routed* marks a frame the local anycast gateway is routing into the VNI (its source is
        the shared gateway MAC): skip the EVPN host-learning / ARP-suppression so we do not learn
        the gateway MAC as a host or answer our own request -- just replicate it to the peers."""
        vni, cfg = self._vni_for_vlan(vlan)
        if cfg is None or self.vtep_src is None:
            return
        if self.evpn and not routed:
            self._evpn_local_learn(vni, frame, cfg)
            if self._evpn_arp_suppress(frame, vlan, vni):
                return                                 # answered locally from the EVPN table
        learned = None if frame.dst.is_broadcast or frame.dst.is_multicast \
            else self.vxlan_remote.get((vni, frame.dst))
        peers = [learned] if learned is not None else self._bum_peers(vni, cfg)
        if not peers:
            return
        from ..packets import PROTO_UDP, VXLAN_PORT, IPv4Packet, UdpDatagram, VxlanPacket
        inner = replace(frame, vlan=0)                 # the inner frame travels untagged
        udp = UdpDatagram(VXLAN_PORT, VXLAN_PORT, VxlanPacket(vni, inner))
        for peer in peers:
            pkt = IPv4Packet(self.vtep_src, peer, self.default_ttl, udp,
                             protocol=PROTO_UDP, ident=next(self._ip_ident))
            self.send_ip(pkt)

    # -- EVPN control plane (proactive MAC/IP distribution + ARP suppression) ----------------
    def _peer_vtep(self, peer_ip):
        topo = getattr(self.engine, "topology", None)
        if topo is None:
            return None
        return next((d for d in topo.devices.values()
                     if getattr(d, "evpn", False) and getattr(d, "vtep_src", None) == peer_ip), None)

    def _evpn_local_learn(self, vni, frame, cfg) -> None:
        """Learn a local host's MAC (and IP from ARP) and advertise it to EVPN peers."""
        if frame.src.is_broadcast or frame.src.is_multicast:
            return
        from ..packets import ETH_ARP
        ip = None
        if frame.ethertype == ETH_ARP and getattr(frame.payload, "sender_ip", None) is not None:
            ip = frame.payload.sender_ip
        prev = self.evpn_local.get((vni, frame.src), "none")
        if prev == ip and (vni, frame.src) in self.evpn_local:
            return                                     # already advertised, nothing new
        self.evpn_local[(vni, frame.src)] = ip
        self.evpn_fabric_sync()                            # keep type-3/type-5 routes current
        for peer_ip in cfg.get("peers", []):
            peer = self._peer_vtep(peer_ip)
            if peer is not None:
                peer._evpn_remote_learn(vni, frame.src, ip, self.vtep_src)

    def _evpn_remote_learn(self, vni, mac, ip, from_vtep) -> None:
        self.vxlan_remote[(vni, mac)] = from_vtep      # control-plane MAC reachability (no flooding)
        if ip is not None:
            self.evpn_arp[(vni, ip)] = mac
            # Anycast gateway: feed the remote host into the SVI's ARP cache so routing into the
            # VNI resolves it from the control plane instead of flooding an ARP across the overlay.
            cfg = self.vxlan.get(vni)
            svi = self.svi_for_vlan(cfg.get("vlan")) if cfg else None
            if svi is not None and svi.vlan in self.anycast_gw:
                self.arp.learn(ip, mac, svi, self.engine.now)

    def _evpn_arp_suppress(self, frame, vlan, vni) -> bool:
        """Answer an ARP request locally from the EVPN table instead of flooding the overlay."""
        from ..packets import ETH_ARP, ArpPacket, EthernetFrame
        arp = frame.payload
        if frame.ethertype != ETH_ARP or getattr(arp, "op", "") != "request":
            return False
        mac = self.evpn_arp.get((vni, arp.target_ip))
        if mac is None:
            return False
        reply = ArpPacket("reply", mac, arp.target_ip, arp.sender_mac, arp.sender_ip)
        self._flood_local(EthernetFrame(mac, frame.src, ETH_ARP, reply), vlan)
        return True

    # -- EVPN type-3 (inclusive multicast) and type-5 (IP prefix) ---------------------------
    def _bum_peers(self, vni, cfg):
        """BUM replication target set: static peers plus the type-3 (IMET) learned members."""
        peers = set(cfg.get("peers", [])) | set(self.evpn_imet.get(vni, set()))
        return list(peers)

    def evpn_fabric_sync(self) -> None:
        """Advertise our type-3 (per-VNI membership) and type-5 (anycast-gateway subnets)
        routes to every peer VTEP, and pull theirs in.  Computed like the type-2 distribution:
        pushed directly between VTEPs rather than carried in real BGP l2vpn-evpn updates."""
        if not (self.evpn and self.vtep_src is not None):
            return
        peers = {p for cfg in self.vxlan.values() for p in cfg.get("peers", [])}
        for peer_ip in peers:
            peer = self._peer_vtep(peer_ip)
            if peer is None:
                continue
            for vni in self.vxlan:                         # type-3 IMET: tell the peer we are in this VNI
                peer._evpn_imet_learn(vni, self.vtep_src)
                self._evpn_imet_learn(vni, peer_ip)
            for addr in self.anycast_gw.values():          # type-5: our gateway subnet lives behind us
                from ..addresses import IPv4Interface
                prefix = str(IPv4Interface(addr).network)
                peer._evpn_type5_learn(prefix, self.vtep_src)

    def _evpn_imet_learn(self, vni, vtep_ip) -> None:
        if vtep_ip != self.vtep_src:
            self.evpn_imet.setdefault(vni, set()).add(vtep_ip)

    def _evpn_type5_learn(self, prefix, vtep_ip) -> None:
        if vtep_ip != self.vtep_src:
            self.evpn_type5[prefix] = vtep_ip

    def _apply_anycast_gw(self) -> None:
        """Bring up a distributed anycast-gateway SVI (shared IP + MAC) for each mapped VLAN."""
        if not self.anycast_gw:
            return
        from ..addresses import IPv4Interface, MacAddress
        self.ip_routing = True
        mac = MacAddress.parse(self.anycast_mac)
        for vlan, addr in self.anycast_gw.items():
            self.add_vlan(vlan)
            svi = self.add_svi(vlan)
            svi.ip = IPv4Interface(addr)
            svi.mac = mac
            svi.admin_up = True

    def set_anycast_gw(self, vlan: int, addr: str | None) -> None:
        """Panel/CLI helper: map (or clear) a distributed anycast gateway on *vlan*."""
        if addr:
            self.anycast_gw[int(vlan)] = addr
            self._apply_anycast_gw()
        else:
            self.anycast_gw.pop(int(vlan), None)

    def _vxlan_receive(self, pkt, port) -> None:
        """Decapsulate a VXLAN packet and inject the inner frame into the local segment."""
        udp = pkt.payload
        vx = getattr(udp, "data", None)
        from ..packets import VxlanPacket
        if not isinstance(vx, VxlanPacket):
            return
        cfg = self.vxlan.get(vx.vni)
        if cfg is None or vx.frame is None:
            return
        vlan = cfg.get("vlan")
        if vlan is None or vlan not in self.vlans:
            return
        self.vxlan_remote[(vx.vni, vx.frame.src)] = pkt.src   # flood-and-learn the remote MAC
        self._flood_local(vx.frame, vlan)

    def _flood_local(self, frame, vlan) -> None:
        """Forward a frame to local physical members of *vlan* only (no VXLAN re-encapsulation)."""
        entry = None if frame.dst.is_broadcast or frame.dst.is_multicast else self.lookup(frame.dst, vlan)
        targets = [entry.port] if entry is not None else self.l2_ports()
        for p in targets:
            if not p.is_up or not self.forwarding(p):
                continue
            member, tag = p.vlan_out(vlan)
            if member:
                p.send(frame if frame.vlan == tag else replace(frame, vlan=tag))
        if self.svis():
            self._to_l3(frame, vlan)                   # an SVI in this VNI can receive too

    def _switch_qos(self, frame, port):
        from ..packets import IPv4Packet
        from ..security.qos import apply
        if not isinstance(frame.payload, IPv4Packet):
            return frame
        pkt = apply(self, self.qos[port.qos_out], frame.payload, port, "out")
        return None if pkt is None else (frame if pkt is frame.payload else replace(frame, payload=pkt))

    # -- port security / DHCP snooping ------------------------------------------------------------
    def _port_security(self, frame: EthernetFrame, port: Port) -> bool:
        ps = port.psec
        macs = ps.setdefault("macs", [])
        src = frame.src.cisco()
        if src in macs:
            return True
        if len(macs) < int(ps.get("max", 1)):
            macs.append(src)
            if not ps.get("sticky"):
                ps.setdefault("dynamic", []).append(src)
            return True
        ps["violations"] = ps.get("violations", 0) + 1
        ps["last"] = src
        mode = ps.get("violation", "shutdown")
        if mode == "shutdown":
            port.err_disabled = True
            port.set_admin(False)
            self.console(f"%PM-4-ERR_DISABLE: psecure-violation error detected on {port.short}, putting {port.short} "
                         "in err-disable state")
            self.console(f"%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address "
                         f"{src} on port {port.name}.")
        elif mode == "restrict":
            self.console(f"%PORT_SECURITY-2-PSECURE_VIOLATION: Security violation occurred, caused by MAC address "
                         f"{src} on port {port.name}.")
        return False

    def _insert_option82(self, frame, port, vlan):
        """Snooping switches add relay agent information to client requests (IOS default)."""
        from ..packets import IPv4Packet, UdpDatagram
        from ..services.dhcp import DhcpMessage
        pkt = frame.payload
        if not isinstance(pkt, IPv4Packet) or not isinstance(pkt.payload, UdpDatagram) or pkt.payload.dport != 67:
            return frame
        m = pkt.payload.data
        if not isinstance(m, DhcpMessage) or m.option82 or m.kind not in ("DISCOVER", "REQUEST"):
            return frame
        m2 = replace(m, option82=(f"vlan{vlan}-{port.short}", self.hostname))
        return replace(frame, payload=replace(pkt, payload=replace(pkt.payload, data=m2)))

    def _dhcp_snoop(self, frame: EthernetFrame, port: Port, vlan: int) -> bool:
        from ..packets import IPv4Packet, UdpDatagram
        vlans = self.dhcp_snooping.get("vlans") or []
        if vlans and vlan not in vlans:
            return True
        pkt = frame.payload
        if not isinstance(pkt, IPv4Packet) or not isinstance(pkt.payload, UdpDatagram):
            return True
        udp = pkt.payload
        if udp.sport == 67 and udp.dport == 68:                     # server -> client
            if not port.dhcp_trust:
                port.drops += 1
                self.dhcp_snooping["dropped"] = self.dhcp_snooping.get("dropped", 0) + 1
                self.console(f"%DHCP_SNOOPING-5-DHCP_SNOOPING_UNTRUSTED_PORT: DHCP_SNOOPING drop message on "
                             f"untrusted port, message type: DHCPOFFER, MAC sa: {frame.src.cisco()}")
                return False
            m = udp.data
            if getattr(m, "kind", None) == "ACK":
                mac = m.chaddr.cisco() if hasattr(m, "chaddr") else str(getattr(m, "mac", ""))
                entry = self.lookup(getattr(m, "chaddr", getattr(m, "mac", None)), vlan) if hasattr(m, "chaddr") else None
                self.snoop_bindings[mac] = {"ip": str(m.yiaddr), "vlan": vlan,
                                            "port": entry.port.name if entry else "", "lease": getattr(m, "lease", 86400)}
        return True

    def _transparent(self, frame: EthernetFrame, port: Port) -> None:
        """Forward without looking at VLANs (frames keep whatever tag they have)."""
        key = frame.vlan or 1
        if not frame.src.is_broadcast:
            self.mac_table[(key, frame.src)] = MacEntry(frame.src, port, self.engine.now, key)
        if self.svis() and self._to_l3(frame, key):
            return
        entry = None if frame.dst.is_broadcast else self.lookup(frame.dst, key)
        targets = [entry.port] if entry is not None else self.l2_ports()
        for p in targets:
            if p is not port and p.is_up and self.forwarding(p):
                p.send(frame)

    def lookup(self, mac: MacAddress, vlan: int = 1) -> MacEntry | None:
        if getattr(self, "cam_overflow", False):
            return None                                # table full: fail-open, flood everywhere
        e = self.mac_table.get((vlan, mac))
        if e and self.engine.now - e.learned_at > self.aging:
            del self.mac_table[(vlan, mac)]
            return None
        return e

    def mac_entries(self) -> list[MacEntry]:
        for vlan, mac in list(self.mac_table):
            self.lookup(mac, vlan)
        names = list(self.ports)
        return sorted(self.mac_table.values(),
                      key=lambda e: (e.vlan, names.index(e.port.name), e.mac.value))

    def to_config(self) -> dict:
        cfg = super().to_config()
        if not cfg.get("static_routes"):
            cfg.pop("static_routes", None)
        if self.ip_routing is not None:
            cfg["ip_routing"] = self.ip_routing
        if self.dhcp_snooping["enabled"] or self.dhcp_snooping.get("vlans"):
            cfg["dhcp_snooping"] = {"enabled": self.dhcp_snooping["enabled"],
                                    "vlans": sorted(self.dhcp_snooping.get("vlans") or [])}
            if not self.dhcp_snooping.get("option82", True):
                cfg["dhcp_snooping"]["option82"] = False
        if self.default_gateway is not None:
            cfg["default_gateway"] = str(self.default_gateway)
        if self.vlans != {1: "default"}:
            cfg["vlans"] = {str(k): v for k, v in sorted(self.vlans.items())}
        from .stp import default_enabled, default_mode
        stp = self.stp.to_config()
        if stp != {"enabled": default_enabled(self.vendor), "mode": default_mode(self.vendor), "priority": 32768,
                   "costs": {}, "edge": []}:
            cfg["stp"] = stp
        if self.vendor == "mikrotik":
            cfg["vlan_filtering"] = self.vlan_filtering
            if self.bridge_vlans:
                cfg["bridge_vlans"] = [dict(e) for e in self.bridge_vlans]
        if self.vxlan:
            cfg["vxlan"] = {str(vni): {"vlan": c.get("vlan"), "peers": [str(p) for p in c.get("peers", [])]}
                            for vni, c in self.vxlan.items()}
            if self.vtep_src is not None:
                cfg["vtep_src"] = str(self.vtep_src)
            if self.evpn:
                cfg["evpn"] = True
        if self.anycast_gw:
            cfg["anycast_gw"] = {str(v): a for v, a in self.anycast_gw.items()}
            cfg["anycast_mac"] = self.anycast_mac
        from ..security import l2attack
        l2attack.to_config(self, cfg)
        return cfg

    def apply_config(self, cfg: dict) -> None:
        self.vlans = {1: "Default" if self.vendor == "extreme" else "default"}
        self.vlans.update({int(k): v for k, v in cfg.get("vlans", {}).items()})
        if self.vendor == "mikrotik":
            self.vlan_filtering = bool(cfg.get("vlan_filtering", False))
            self.bridge_vlans = [dict(e) for e in cfg.get("bridge_vlans", [])]
        self.stp.apply_config(cfg.get("stp", {}))
        self.ip_routing = cfg.get("ip_routing")
        ds = cfg.get("dhcp_snooping") or {}
        self.dhcp_snooping = {"enabled": bool(ds.get("enabled")), "vlans": list(ds.get("vlans", [])),
                              "option82": ds.get("option82", True)}
        from ..addresses import IPv4Address
        self.default_gateway = IPv4Address(cfg["default_gateway"]) if cfg.get("default_gateway") else None
        self.vxlan = {int(vni): {"vlan": c.get("vlan"), "peers": [IPv4Address(p) for p in c.get("peers", [])]}
                      for vni, c in cfg.get("vxlan", {}).items()}
        self.vtep_src = IPv4Address(cfg["vtep_src"]) if cfg.get("vtep_src") else None
        self.evpn = bool(cfg.get("evpn", False))
        self.vxlan_remote = {}
        self.evpn_local = {}
        self.evpn_arp = {}
        self.evpn_imet = {}
        self.evpn_type5 = {}
        self.anycast_gw = {int(v): a for v, a in cfg.get("anycast_gw", {}).items()}
        self.anycast_mac = cfg.get("anycast_mac", self.anycast_mac)
        from ..security import l2attack
        l2attack.apply_config(self, cfg)
        super().apply_config(cfg)
        self._apply_anycast_gw()

    def clear_mac_table(self) -> None:
        self.mac_table.clear()

    def _send_lacpdu(self, port: Port) -> None:
        """One LACP/PAgP frame per negotiation, so the simulation shows the bundle forming."""
        from ..addresses import MacAddress
        from ..port import channel_protocol
        from ..packets import EthernetFrame
        dst = MacAddress(0x0180C2000002) if channel_protocol(port.channel_mode) == "LACP" else MacAddress(0x01000CCCCCCC)
        port.send(EthernetFrame(port.mac, dst, "LACP", LacpPdu(channel_protocol(port.channel_mode),
                                                               port.channel_mode, port.channel_group)))

    def reset_protocols(self) -> None:
        super().reset_protocols()
        self.ip_routing = None
        self.default_gateway = None

    def link_state_changed(self, port: Port) -> None:
        if port.is_svi:
            Router.link_state_changed(self, port)
            return
        if getattr(self, "mgmt", None) is not None:
            self.mgmt.link_event(port)
        if port.channel_group is not None or port.is_channel:
            po = port if port.is_channel else self.channel_for_group(port.channel_group)
            if po is not None:
                for key in [k for k, e in self.mac_table.items() if e.port is po or e.port is port]:
                    del self.mac_table[key]
                if port.is_up and port.channel_mode not in (None, "on"):
                    self._send_lacpdu(port)
        if not port.is_up:
            port.dot1x_ok = False                          # 802.1X: re-authenticate after a link flap
            for key in [k for k, e in self.mac_table.items() if e.port is port]:
                del self.mac_table[key]
        for svi in self.svis():
            Router.link_state_changed(self, svi)
        self.stp.schedule()
        peer = port.peer
        if peer is not None and peer.device.category == "switch" and hasattr(peer.device, "stp"):
            peer.device.stp.schedule()
