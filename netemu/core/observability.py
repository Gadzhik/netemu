"""Observability: flow analytics (NetFlow-style), interface telemetry and a
connectivity doctor.  Pure Python, no Qt.

The :class:`FlowCollector` watches delivered frames (like a collector that sees
every link, the way sFlow sampling would) and aggregates them into flow
records keyed by the IP 5-tuple.  It is opt-in: nothing is counted until
``start()`` is called, so there is no cost during normal simulation.
"""
from __future__ import annotations

from dataclasses import dataclass

from .packets import PROTO_NAMES, IPv4Packet

# nominal on-the-wire sizes (bytes) -- NetEmu frames are abstract, so flows are
# reported in packets with an estimated byte count.
_SIZE = {"ICMP": 98, "TCP": 60, "UDP": 60, "OSPF": 80}
_DEFAULT_SIZE = 64


def _l3(frame):
    """Return the IPv4/IPv6 packet carried by a frame, or None."""
    pkt = getattr(frame, "payload", None)
    if isinstance(pkt, IPv4Packet):
        return pkt
    # IPv6 packets expose the same src/dst/payload attributes
    if pkt is not None and hasattr(pkt, "src") and hasattr(pkt, "dst") and hasattr(pkt, "payload"):
        return pkt
    return None


def _proto_name(pkt) -> str:
    proto = getattr(pkt, "protocol", None)
    if isinstance(proto, int):
        return PROTO_NAMES.get(proto, str(proto))
    nh = getattr(pkt, "next_header", None)       # IPv6
    return PROTO_NAMES.get(nh, "IPv6") if nh is not None else "IP"


def _ports(pkt) -> tuple[int, int]:
    l4 = getattr(pkt, "payload", None)
    return int(getattr(l4, "sport", 0) or 0), int(getattr(l4, "dport", 0) or 0)


@dataclass
class Flow:
    src: str
    dst: str
    proto: str
    sport: int
    dport: int
    packets: int = 0
    bytes: int = 0
    first_ms: float = 0.0
    last_ms: float = 0.0

    @property
    def key(self):
        return (self.src, self.dst, self.proto, self.sport, self.dport)

    def label(self) -> str:
        s = self.src if not self.sport else f"{self.src}:{self.sport}"
        d = self.dst if not self.dport else f"{self.dst}:{self.dport}"
        return f"{s} -> {d} {self.proto}"


class FlowCollector:
    """Aggregates delivered IP traffic into NetFlow-style records."""

    def __init__(self, topology) -> None:
        self.topology = topology
        self.engine = topology.engine
        self.flows: dict[tuple, Flow] = {}
        self.running = False
        self.engine.subscribe("frame_delivered", self._on_frame)

    def start(self) -> None:
        self.running = True

    def stop(self) -> None:
        self.running = False

    def clear(self) -> None:
        self.flows.clear()

    def _on_frame(self, ev) -> None:
        if not self.running:
            return
        pkt = _l3(ev.info.get("frame"))
        if pkt is None:
            return
        proto = _proto_name(pkt)
        sport, dport = _ports(pkt)
        key = (str(pkt.src), str(pkt.dst), proto, sport, dport)
        f = self.flows.get(key)
        if f is None:
            f = self.flows[key] = Flow(str(pkt.src), str(pkt.dst), proto, sport, dport,
                                       first_ms=self.engine.now)
        f.packets += 1
        f.bytes += _SIZE.get(proto, _DEFAULT_SIZE)
        f.last_ms = self.engine.now

    def records(self) -> list[Flow]:
        return list(self.flows.values())

    def top_talkers(self, n: int = 20) -> list[Flow]:
        return sorted(self.flows.values(), key=lambda f: f.bytes, reverse=True)[:n]

    def by_host(self) -> dict[str, int]:
        """Bytes sent per source address (who talks the most)."""
        out: dict[str, int] = {}
        for f in self.flows.values():
            out[f.src] = out.get(f.src, 0) + f.bytes
        return out


def collector(topology) -> FlowCollector:
    """Return (creating on first use) the topology's flow collector."""
    c = getattr(topology, "_flows", None)
    if c is None:
        c = FlowCollector(topology)
        topology._flows = c
    return c


@dataclass
class IfaceStat:
    device: str
    port: str
    tx_frames: int = 0
    rx_frames: int = 0
    up: bool = True


def interface_stats(topology) -> list[IfaceStat]:
    """Per-port frame counters across the network, for interface telemetry."""
    out: list[IfaceStat] = []
    for d in topology.devices.values():
        for p in d.ports.values():
            tx = getattr(p, "tx_frames", 0)
            rx = getattr(p, "rx_frames", 0)
            if tx or rx or getattr(p, "link", None) is not None:
                out.append(IfaceStat(d.name, p.name, tx, rx, bool(getattr(p, "is_up", True))))
    return out


@dataclass
class DiagStep:
    ok: bool
    text: str


def connectivity_report(topology, src_name: str, target: str) -> tuple[bool, list[str]]:
    """Diagnose reachability from *src_name* to *target* (an IP address).

    Returns (reachable, messages).  Reachability is tested with a real ping on
    the running simulation; the messages explain any failure (reusing the same
    path-walk analysis as the lab hints).
    """
    from .diagnose import ping_hints, _device
    src = _device(topology, src_name)
    if src is None:
        return False, [f"no device named {src_name}"]
    reachable = _ping(topology, src, target)
    if reachable:
        return True, []
    msgs = ping_hints(topology, src_name, target)
    return False, msgs or ["No reply; check the reverse path and any firewalls on the way."]


def _ping(topology, dev, target: str) -> bool:
    """Run a short ping and report whether any reply came back."""
    s = dev.create_cli()
    if s is None:
        return False
    out: list[str] = []
    job = s.execute(f"ping {target}", out.append)
    if job is not None:
        topology.engine.run_until(lambda: job.done)
    text = "".join(out).lower()
    # success markers across vendors / host shells
    if "!!!" in text or "bytes from" in text or "reply from" in text:
        return True
    if "success rate is 0" in text or "100% packet loss" in text or "100% loss" in text:
        return False
    return "ttl=" in text or "time=" in text or "icmp_seq" in text
