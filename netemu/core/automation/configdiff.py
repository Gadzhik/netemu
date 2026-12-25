"""Structured diff between two vendor-neutral configuration dicts.

The configuration a device returns from ``to_config()`` is a tree of dicts,
lists and scalars.  :func:`diff_config` flattens both trees to dotted paths and
reports every leaf that was added, removed or changed.  This is vendor neutral:
the same diff works for a Cisco router, a Juniper router or a Linux host.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ConfigChange:
    """One leaf difference between two configs."""
    path: str                 # dotted path, e.g. "interfaces.Gi0/0.ip"
    kind: str                 # "added" | "removed" | "changed"
    old: Any = None
    new: Any = None

    def describe(self) -> str:
        if self.kind == "added":
            return f"+ {self.path} = {_fmt(self.new)}"
        if self.kind == "removed":
            return f"- {self.path} = {_fmt(self.old)}"
        return f"~ {self.path}: {_fmt(self.old)} -> {_fmt(self.new)}"


def _fmt(v: Any) -> str:
    if isinstance(v, str):
        return v
    return repr(v)


def _flatten(obj: Any, prefix: str = "") -> dict[str, Any]:
    """Flatten a config tree to {dotted path: leaf value}.

    Dicts recurse; lists and scalars are treated as leaf values so that, e.g.,
    a routing table or a list of addresses is compared as a whole.
    """
    out: dict[str, Any] = {}
    if isinstance(obj, dict):
        if not obj:
            out[prefix] = {}
            return out
        for k, v in obj.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            out.update(_flatten(v, key))
    else:
        out[prefix] = obj
    return out


def diff_config(old: dict | None, new: dict | None) -> list[ConfigChange]:
    """Return the leaf-level changes turning *old* into *new* (sorted by path)."""
    fa = _flatten(old or {})
    fb = _flatten(new or {})
    changes: list[ConfigChange] = []
    for path in sorted(set(fa) | set(fb)):
        if path not in fa:
            changes.append(ConfigChange(path, "added", new=fb[path]))
        elif path not in fb:
            changes.append(ConfigChange(path, "removed", old=fa[path]))
        elif fa[path] != fb[path]:
            changes.append(ConfigChange(path, "changed", old=fa[path], new=fb[path]))
    return changes


def format_changes(changes: list[ConfigChange]) -> str:
    """One change per line (``+``/``-``/``~``), or a note when there are none."""
    if not changes:
        return "(no differences)"
    return "\n".join(c.describe() for c in changes)


def diff_text(old_text: str, new_text: str) -> str:
    """A unified-style line diff of two config texts (for CLI rendering)."""
    import difflib
    a = (old_text or "").splitlines()
    b = (new_text or "").splitlines()
    lines = list(difflib.unified_diff(a, b, "startup-config", "running-config", lineterm=""))
    if not lines:
        return "(no differences)"
    return "\n".join(lines)
