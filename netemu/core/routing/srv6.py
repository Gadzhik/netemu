"""SRv6: segment routing over IPv6 (simplified, computed End behavior).

An SRv6 *policy* steers traffic to a destination prefix through an ordered list
of segment IDs (SIDs) -- IPv6 addresses owned by waypoint routers (their End
SIDs, typically a loopback in the router's locator block).  The ingress router
encapsulates by setting the packet's destination to the first SID and attaching
a Segment Routing Header (SRH) that carries the remaining SIDs and the original
(final) destination.  Each waypoint that owns the active SID performs the End
behavior: advance to the next SID (decrement Segments Left).  The last segment
restores the final destination and the packet is routed natively from there.

Like PIM / EVPN elsewhere in this project, the SRH is modelled as a payload
field rather than encoded on the wire byte-for-byte; the packet analyzer shows
it as a layer.  TI-LFA, flavors (PSP/USP/USD), uSID compression and real IS-IS /
BGP SID advertisement are out of scope -- the segment list is configured, not
signalled.
"""
from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv6Address, IPv6Network


@dataclass(frozen=True)
class Srh:
    """Segment Routing Header. ``remaining[0]`` is the active SID (== packet dst)."""
    remaining: tuple           # SIDs still to visit, in order
    final: IPv6Address         # original destination, restored after the last segment

    @property
    def segments_left(self) -> int:
        return len(self.remaining)

    def layer_lines(self) -> list[str]:
        segs = " -> ".join(str(s) for s in self.remaining) or "-"
        return [f"Segments left: {self.segments_left}", f"Segment list: {segs}", f"Final destination: {self.final}"]


@dataclass
class Srv6Policy:
    name: str
    dst: IPv6Network           # destination prefix this policy steers
    sids: list                 # list[IPv6Address] waypoint End SIDs, in order

    def to_dict(self) -> dict:
        return {"name": self.name, "dst": str(self.dst), "sids": [str(s) for s in self.sids]}

    @classmethod
    def from_dict(cls, d: dict) -> "Srv6Policy":
        return cls(d["name"], IPv6Network(d["dst"]), [IPv6Address(s) for s in d.get("sids", [])])


def steer(device, pkt):
    """At the ingress: if a policy matches ``pkt.dst`` and no SRH is present yet,
    encapsulate.  Returns a (possibly new) IPv6Packet."""
    from ..stack.ipv6 import IPv6Packet
    if getattr(pkt, "srh", None) is not None:
        return pkt
    pols = getattr(device, "srv6_policies", None)
    if not pols:
        return pkt
    best = None
    for p in pols.values():
        if p.sids and pkt.dst in p.dst and (best is None or p.dst.prefixlen > best.dst.prefixlen):
            best = p
    if best is None:
        return pkt
    remaining = tuple(best.sids)
    if device.owns_ip6(remaining[0]):          # first SID is ourselves: nothing to steer
        return pkt
    device.srv6_stats["steered"] = device.srv6_stats.get("steered", 0) + 1
    return IPv6Packet(pkt.src, remaining[0], pkt.hlim, pkt.payload, pkt.next_header, Srh(remaining, pkt.dst))


def on_endpoint(device, pkt, port) -> bool:
    """End behavior: this router owns the active SID.  Advance the segment list
    and forward; the last segment restores the final destination.  Returns True
    when SRv6 handled the packet."""
    from ..stack.ipv6 import IPv6Packet
    srh = getattr(pkt, "srh", None)
    if srh is None or not device.owns_ip6(pkt.dst):
        return False
    device.srv6_stats["endpoint"] = device.srv6_stats.get("endpoint", 0) + 1
    hl = pkt.hlim - 1
    if hl < 1:
        return True                            # hop limit expired inside the SR domain: drop
    rest = srh.remaining[1:]
    if rest:                                    # still inside the SR domain: go to the next SID
        device.send_ip6(IPv6Packet(pkt.src, rest[0], hl, pkt.payload, pkt.next_header, Srh(rest, srh.final)))
    else:                                       # last segment: strip the SRH, route to the final destination
        device.srv6_stats["decap"] = device.srv6_stats.get("decap", 0) + 1
        final = IPv6Packet(pkt.src, srh.final, hl, pkt.payload, pkt.next_header)
        if device.owns_ip6(srh.final):
            device._deliver6(final, port)
        else:
            device.send_ip6(final)
    return True


__all__ = ["Srh", "Srv6Policy", "steer", "on_endpoint"]
