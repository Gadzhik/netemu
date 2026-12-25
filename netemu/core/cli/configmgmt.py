"""Shared, vendor-neutral CLI helpers for configuration management.

Each vendor session wires its own native keywords (Cisco ``archive``/``configure
replace``, Juniper ``rollback``, Huawei ``rollback configuration`` ...) to these
helpers, so checkpoints, rollback and config diffs behave identically across
every dialect.  All state lives in :mod:`netemu.core.automation.archive`.
"""
from __future__ import annotations

from ..automation import archive as _arch
from ..automation.configdiff import diff_config, format_changes


def cli_checkpoint(device, label: str = "") -> str:
    """Snapshot the running config; returns a one-line confirmation."""
    entry = _arch.checkpoint(device, label)
    return f"Saved configuration checkpoint '{entry['label']}'."


def cli_list(device) -> str:
    """List the stored checkpoints, newest last (Cisco ``show archive`` style)."""
    arch = _arch.device_archive(device)
    if not arch.checkpoints:
        return "No configuration checkpoints saved."
    lines = ["Idx  Time                 Label"]
    for i, e in enumerate(arch.checkpoints):
        lines.append(f"{i:<4} {e['time']:<20} {e['label']}")
    if arch.golden is not None:
        lines.append("golden config: set")
    return "\n".join(lines)


def cli_rollback(device, which: "int | str" = -1) -> str:
    """Restore a checkpoint (default: the most recent); returns a message."""
    if _arch.rollback(device, which):
        return "Rollback complete; running configuration restored."
    return f"% No such checkpoint: {which}"


def _reference(device, against: str):
    """Return (config dict, label) to diff the running config against."""
    arch = _arch.device_archive(device)
    if against == "startup":
        return device.startup_config, "startup-config"
    if against == "golden":
        return arch.golden, "golden config"
    return arch.latest(), "last checkpoint"


def cli_diff(device, against: str = "startup") -> str:
    """Show how the running config differs from startup / golden / checkpoint."""
    ref, label = _reference(device, against)
    if ref is None:
        return f"% No {label} to compare against."
    changes = diff_config(ref, device.to_config())
    header = f"Differences (running vs {label}):"
    return header + "\n" + format_changes(changes)


def cli_set_golden(device) -> str:
    """Mark the running config as the golden (reference) config."""
    _arch.set_golden(device)
    return "Running configuration marked as golden (reference)."


def auto_checkpoint(device, label: str = "save") -> None:
    """Record a checkpoint when a device persists its config (write/commit/save).

    Only snapshots when the running config actually changed since the last
    checkpoint, so repeated saves do not flood the archive.
    """
    arch = _arch.device_archive(device)
    last = arch.latest()
    cur = device.to_config()
    if last is None or diff_config(last, cur):
        arch.save(cur, label)
