"""Bidirectional Forwarding Detection (RFC 5880), asynchronous mode.

Before 0.21.0 BFD liveness was computed from topology interface state.  Now a
router with a BFD neighbour sends real BFD control packets (single-hop, UDP
3784) at its transmit interval and runs the Down -> Init -> Up state machine;
the session is declared down when ``multiplier`` consecutive packets are missed
(the detection timer).  The packets ride the normal forwarding path, so they
animate in simulation mode and serialise into a .pcap that Wireshark decodes.

Both ends must run BFD for a session to come up, exactly as on real gear.  When
only the near end is configured no session forms, so ``Router._bfd_up`` falls
back to the old computed liveness and single-ended demos keep working.
"""
from __future__ import annotations

from dataclasses import dataclass

BFD_PORT = 3784                 # single-hop control (RFC 5881)
BFD_ECHO_PORT = 3785            # echo (looped back by the peer's data plane)
_SRC_PORT = 49152               # our ephemeral source port (RFC 5881 picks 49152-65535)
_STATE_NUM = {"AdminDown": 0, "Down": 1, "Init": 2, "Up": 3}
_NUM_STATE = {v: k for k, v in _STATE_NUM.items()}
_AUTH_NAMES = {"simple": "Simple Password", "md5": "Keyed MD5", "sha1": "Keyed SHA1"}


def auth_tuple(auth) -> "tuple | None":
    """Normalise a neighbour's auth config dict to a comparable (type, keyid, key) tuple."""
    if not auth:
        return None
    return (str(auth.get("type", "simple")), int(auth.get("keyid", 1)), str(auth.get("key", "")))


@dataclass
class BfdPacket:
    """A BFD control packet.  ``auth`` is an optional (type, keyid, key) tuple."""
    state: str                  # "AdminDown" | "Down" | "Init" | "Up"
    my_disc: int
    your_disc: int
    min_tx: int                 # Desired Min TX interval, ms
    min_rx: int                 # Required Min RX interval, ms
    mult: int                   # Detect multiplier
    diag: int = 0
    auth: "tuple | None" = None
    label = "BFD"

    def summary(self) -> str:
        a = " +auth" if self.auth else ""
        return f"BFD {self.state} (my {self.my_disc}, your {self.your_disc}){a}"

    def layer_lines(self) -> list:
        lines = ["Version: 1", f"Diagnostic: {self.diag}",
                 f"Session State: {self.state}",
                 f"Authentication Present: {'Yes' if self.auth else 'No'}",
                 f"My Discriminator: {self.my_disc}",
                 f"Your Discriminator: {self.your_disc}",
                 f"Desired Min TX Interval: {self.min_tx * 1000} us",
                 f"Required Min RX Interval: {self.min_rx * 1000} us",
                 f"Detect Multiplier: {self.mult}"]
        if self.auth:
            lines += [f"Auth Type: {_AUTH_NAMES.get(self.auth[0], self.auth[0])}",
                      f"Auth Key ID: {self.auth[1]}"]
        return lines


@dataclass
class BfdEcho:
    """A BFD echo packet (UDP 3785).  The peer loops it back unchanged, so the
    sender tests the forwarding path without the peer's BFD control plane."""
    disc: int
    reply: bool = False
    label = "BFD Echo"

    def summary(self) -> str:
        return f"BFD Echo {'reply' if self.reply else 'request'} (disc {self.disc})"

    def layer_lines(self) -> list:
        return [f"My Discriminator: {self.disc}", f"Direction: {'reply' if self.reply else 'request'}"]


class BfdSession:
    """Runtime state of one neighbour session (not persisted; config is)."""
    __slots__ = ("ip", "state", "local_disc", "remote_disc", "last_rx",
                 "remote_tx", "remote_rx", "remote_mult", "echo_rx")

    def __init__(self, ip: str, disc: int):
        self.ip = ip
        self.state = "Down"
        self.local_disc = disc
        self.remote_disc = 0
        self.last_rx: float | None = None     # time of the last control packet from the peer
        self.echo_rx: float | None = None     # time of the last echo looped back
        self.remote_tx = 300
        self.remote_rx = 300
        self.remote_mult = 3


class Bfd:
    """Per-router BFD engine.  Reads the neighbour config from ``dev.bfd`` and
    keeps one :class:`BfdSession` per configured neighbour."""

    def __init__(self, dev):
        self.dev = dev
        self.sessions: dict[str, BfdSession] = {}
        self._timer = None
        self._disc_seq = 0

    # -- lifecycle -----------------------------------------------------------
    def reset(self) -> None:
        self.sessions.clear()
        self._timer = None

    def _next_disc(self) -> int:
        self._disc_seq += 1
        return ((id(self.dev) & 0xFFF) << 16) | (self._disc_seq & 0xFFFF)

    def session(self, ip, create: bool = False) -> "BfdSession | None":
        key = str(ip)
        s = self.sessions.get(key)
        if s is None and create:
            s = self.sessions[key] = BfdSession(key, self._next_disc())
        return s

    def up(self, ip) -> "bool | None":
        """Real session verdict: True/False once control packets have been
        verified, else None so the caller falls back to computed liveness.

        When the neighbour is configured with echo or authentication the session
        is *strict*: a real verified session is required, so an unverified
        session (e.g. an auth mismatch, which silently drops every packet) reads
        as down instead of falling back to the computed check."""
        key = str(ip)
        cfg = self.dev.bfd.get(key, {})
        strict = bool(cfg.get("auth") or cfg.get("echo"))
        s = self.sessions.get(key)
        if s is not None and s.last_rx is not None:
            return s.state == "Up"
        return False if strict else None

    # -- timer ---------------------------------------------------------------
    def _interval(self) -> float:
        txs = [int(v.get("min_tx", 300)) for v in self.dev.bfd.values()]
        return float(max(50, min(txs))) if txs else 300.0

    def _arm(self) -> None:
        if self._timer is None and self.dev.bfd:
            self._timer = self.dev.engine.schedule(self._interval(), self._periodic)

    def _periodic(self) -> None:
        self._timer = None
        self.tick()
        self._arm()

    def _sync(self) -> None:
        for ip in list(self.sessions):
            if ip not in self.dev.bfd:
                del self.sessions[ip]
        for ip in self.dev.bfd:
            self.session(ip, create=True)

    def tick(self) -> None:
        now = self.dev.engine.now
        self._sync()
        changed = False
        for s in self.sessions.values():
            changed |= self._detect(s, now)
            self._send(s)
        if changed:
            self._notify()

    # -- detection + transmit ------------------------------------------------
    def _detect(self, s: BfdSession, now: float) -> bool:
        if s.last_rx is None or s.state == "Down":
            return False
        cfg = self.dev.bfd.get(s.ip, {})
        detect_time = s.remote_mult * max(s.remote_tx, int(cfg.get("min_rx", 300)))
        failed = now - s.last_rx > detect_time
        # Echo mode: once echoes are looping, the data path must keep them alive.
        # Until the first reply arrives we lean on the control packets (echo_rx None),
        # so a peer that never loops back does not false-trigger.
        if not failed and cfg.get("echo") and s.echo_rx is not None:
            if now - s.echo_rx > detect_time:
                failed = True
        if failed:
            s.state, s.remote_disc, s.last_rx, s.echo_rx = "Down", 0, None, None
            return True
        return False

    def _send(self, s: BfdSession) -> None:
        from ..addresses import IPv4Address
        try:
            addr = IPv4Address(s.ip)
        except ValueError:
            return
        port = self.dev._connected_port_for(addr)
        if port is None or port.ip is None or not port.is_up:
            return
        cfg = self.dev.bfd.get(s.ip, {})
        pkt = BfdPacket(s.state, s.local_disc, s.remote_disc,
                        int(cfg.get("min_tx", 300)), int(cfg.get("min_rx", 300)),
                        int(cfg.get("multiplier", 3)), auth=auth_tuple(cfg.get("auth")))
        self.dev.send_udp(s.ip, _SRC_PORT, BFD_PORT, pkt, src=port.ip.ip)
        if cfg.get("echo"):
            self.dev.send_udp(s.ip, BFD_ECHO_PORT, BFD_ECHO_PORT, BfdEcho(s.local_disc), src=port.ip.ip)

    # -- receive -------------------------------------------------------------
    def receive(self, pkt, port) -> None:
        msg = getattr(getattr(pkt, "payload", None), "data", None)
        if not isinstance(msg, BfdPacket):
            return
        src = str(pkt.src)
        cfg = self.dev.bfd.get(src)
        if cfg is None:                             # we are not configured to peer with it
            return
        want = auth_tuple(cfg.get("auth"))
        if want is not None and msg.auth != want:   # authentication mismatch: discard (RFC 5880 6.7)
            return
        s = self.session(src, create=True)
        s.last_rx = self.dev.engine.now
        s.remote_disc = msg.my_disc
        s.remote_tx, s.remote_rx, s.remote_mult = msg.min_tx, msg.min_rx, max(1, msg.mult)
        before = s.state
        self._advance(s, msg.state)
        if s.state != before:
            self._notify()

    def echo_receive(self, pkt, port) -> None:
        """A BFD echo packet (UDP 3785).  A request is looped straight back (the
        peer's data plane does this on real gear, independent of its BFD); a
        reply that carries one of our discriminators keeps the echo alive."""
        msg = getattr(getattr(pkt, "payload", None), "data", None)
        if not isinstance(msg, BfdEcho):
            return
        if not msg.reply:
            src = pkt.src
            port_in = self.dev._connected_port_for(src)
            if port_in is not None and port_in.ip is not None:
                self.dev.send_udp(str(src), BFD_ECHO_PORT, BFD_ECHO_PORT,
                                  BfdEcho(msg.disc, reply=True), src=port_in.ip.ip)
            return
        for s in self.sessions.values():
            if s.local_disc == msg.disc:
                s.echo_rx = self.dev.engine.now
                return

    @staticmethod
    def _advance(s: BfdSession, remote: str) -> None:
        if remote == "AdminDown":
            s.state = "Down"
        elif s.state == "Down":
            if remote == "Down":
                s.state = "Init"
            elif remote == "Init":
                s.state = "Up"
        elif s.state == "Init":
            if remote in ("Init", "Up"):
                s.state = "Up"
        elif s.state == "Up":
            if remote == "Down":
                s.state = "Down"

    def _notify(self) -> None:
        """A session changed state: refresh SD-WAN path choice and FHRP tracking."""
        self.dev.routes_changed()
        if getattr(self.dev, "fhrp", None) is not None and self.dev.fhrp.groups:
            self.dev.fhrp.tick()
