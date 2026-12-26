"""QoS: classification, DSCP marking, policing and shaping (Cisco MQC / Huawei traffic policy).

A policy is an ordered list of classes; the first class whose match fits the packet applies
its actions: set the DSCP value, police to a rate (token bucket with a quarter-second burst —
packets above the rate are dropped), or shape to a rate (a leaky bucket that buffers packets
and releases them at the rate, re-sending them from the engine after a delay instead of
dropping, up to a finite buffer).  The default class matches everything else.  Per-class
counters (matched / dropped / bytes / shaped) back ``show policy-map interface`` and the
QoS-queues panel's live queue gauge."""
from __future__ import annotations

from dataclasses import dataclass, field, replace

DSCP_NAMES = {0: "default", 8: "cs1", 10: "af11", 12: "af12", 14: "af13", 16: "cs2", 18: "af21", 20: "af22",
              22: "af23", 24: "cs3", 26: "af31", 28: "af32", 30: "af33", 32: "cs4", 34: "af41", 36: "af42",
              38: "af43", 40: "cs5", 46: "ef", 48: "cs6", 56: "cs7"}
DSCP_VALUES = {v: k for k, v in DSCP_NAMES.items()}
PROTO = {"icmp": 1, "tcp": 6, "udp": 17, "ospf": 89, "gre": 47}


def parse_dscp(text: str) -> int:
    t = text.lower()
    if t in DSCP_VALUES:
        return DSCP_VALUES[t]
    v = int(t)
    if not 0 <= v <= 63:
        raise ValueError("dscp out of range")
    return v


@dataclass
class QosClass:
    name: str
    match: dict = field(default_factory=dict)       # {"acl": name} | {"protocol": "icmp"} | {"dscp": 46} | {"any": True}
    set_dscp: int | None = None
    police_bps: int | None = None
    shape_bps: int | None = None                    # shaping: buffer + release at this rate (no drop until the buffer fills)
    matched: int = 0
    dropped: int = 0
    bytes: int = 0
    shaped: int = 0                                 # packets delayed by the shaper

    def fits(self, dev, pkt) -> bool:
        m = self.match
        if "class" in m:
            m = getattr(dev, "qos_classes", {}).get(m["class"], {})
        if not m or m.get("any") or self.name == "class-default":
            return True
        if "protocol" in m and pkt.protocol != PROTO.get(m["protocol"], -1):
            return False
        if "dscp" in m and getattr(pkt, "dscp", 0) != m["dscp"]:
            return False
        if "acl" in m:
            acl = getattr(dev, "acls", {}).get(m["acl"])
            if acl is None or not acl.decide(pkt)[0]:
                return False
        from ipaddress import IPv4Address, IPv4Network
        for key in ("src", "dst"):
            if key in m:
                addr = getattr(pkt, key, None)
                if not isinstance(addr, IPv4Address) or addr not in IPv4Network(m[key], strict=False):
                    return False
        return True


@dataclass
class QosPolicy:
    name: str
    classes: list[QosClass] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"name": self.name, "classes": [{"name": c.name, "match": dict(c.match), "set_dscp": c.set_dscp,
                                                "police_bps": c.police_bps, "shape_bps": c.shape_bps}
                                               for c in self.classes]}

    @classmethod
    def from_dict(cls, d: dict) -> "QosPolicy":
        return cls(d["name"], [QosClass(c["name"], dict(c.get("match", {})), c.get("set_dscp"), c.get("police_bps"),
                                        c.get("shape_bps")) for c in d.get("classes", [])])


def parse_rate(text: str) -> int:
    """'64k', '1M', '2.5m', '1000000', '64 Kbps' -> bits per second."""
    t = str(text).strip().lower().replace("bps", "").replace(" ", "")
    mult = 1
    if t and t[-1] in "kmg":
        mult = {"k": 1000, "m": 1000_000, "g": 1000_000_000}[t[-1]]
        t = t[:-1]
    v = int(float(t) * mult)
    if v <= 0:
        raise ValueError("rate must be positive")
    return v


def packet_size(pkt) -> int:
    inner = pkt.payload
    size = getattr(inner, "size", None)
    return 20 + 8 + (size if isinstance(size, int) else 40)


SHAPE_MAX_BUFFER_MS = 500.0                           # finite shaper buffer: beyond this, tail-drop


def _shaper_key(port, direction, policy, cname):
    return (port.name, direction, policy, cname)


def shaper_backlog(dev, port_name, direction, policy, cname, rate_bps, now) -> int:
    """Current shaper backlog in bytes (for the panel's live queue gauge)."""
    st = dev.__dict__.get("_qos_shapers", {}).get((port_name, direction, policy, cname))
    if not st or not rate_bps:
        return 0
    backlog_ms = max(0.0, st.get("next_free", now) - now)
    return int(backlog_ms / 1000.0 * rate_bps / 8)


def apply(dev, policy: QosPolicy, pkt, port, direction: str):
    """Run *pkt* through *policy*; returns the (possibly re-marked) packet, or None when the
    packet is policed (dropped) or shaped (buffered and re-sent later from the engine)."""
    buckets = dev.__dict__.setdefault("_qos_buckets", {})
    now = dev.engine.now
    for c in policy.classes:
        if not c.fits(dev, pkt):
            continue
        c.matched += 1
        size = packet_size(pkt)
        c.bytes += size
        if c.police_bps and getattr(pkt, "flood", None) is not None:
            if pkt.flood.bps > c.police_bps:              # DDoS flow: everything above the rate is dropped
                c.dropped += int(pkt.flood.pps * (1 - c.police_bps / pkt.flood.bps))
                pkt = replace(pkt, flood=pkt.flood.capped_bps(c.police_bps))
        elif c.police_bps:
            key = (port.name, direction, policy.name, c.name)
            burst = max(1500.0, c.police_bps / 8 / 4)
            tokens, last = buckets.get(key, (burst, now))
            tokens = min(burst, tokens + (now - last) / 1000.0 * c.police_bps / 8)
            if tokens < size:
                buckets[key] = (tokens, now)
                c.dropped += 1
                return None
            buckets[key] = (tokens - size, now)
        elif c.shape_bps and getattr(pkt, "flood", None) is not None:
            if pkt.flood.bps > c.shape_bps:               # an aggregate flood cannot be buffered: cap it
                c.shaped += 1
                pkt = replace(pkt, flood=pkt.flood.capped_bps(c.shape_bps))
        elif c.shape_bps:
            held = _shape(dev, _shaper_key(port, direction, policy.name, c.name), size, now, c.shape_bps)
            if held is None:                              # buffer full -> tail drop
                c.dropped += 1
                return None
            if held > 0:                                  # buffer the packet and re-send it after the delay
                c.shaped += 1
                if c.set_dscp is not None:
                    pkt = replace(pkt, dscp=c.set_dscp)
                dev.engine.schedule(held, dev.send_ip, pkt, None)
                return None
        if c.set_dscp is not None:
            pkt = replace(pkt, dscp=c.set_dscp)
        return pkt
    return pkt


def _shape(dev, key, size, now, rate_bps) -> "float | None":
    """Leaky-bucket shaper: returns the ms to hold this packet (0 = send now),
    or None when the finite buffer is full and the packet must be dropped."""
    shapers = dev.__dict__.setdefault("_qos_shapers", {})
    st = shapers.get(key)
    next_free = st["next_free"] if st else now
    ready = max(now, next_free)
    delay = ready - now
    if delay > SHAPE_MAX_BUFFER_MS:
        return None
    tx_ms = size * 8 / rate_bps * 1000.0                 # time to serialise this packet at the shaped rate
    shapers[key] = {"next_free": ready + tx_ms}
    return delay
