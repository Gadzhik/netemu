"""Ansible-lite automation jobs: push a templated set of CLI lines to many
devices at once, with a dry-run that previews the resulting config diff.

A job is vendor neutral in structure; the CLI lines themselves are of course
written in the dialect of the target devices.
"""
from __future__ import annotations

import copy
import re
from dataclasses import dataclass, field
from typing import Any

from .configdiff import ConfigChange, diff_config

_TOKEN = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")


def render_template(template: str, variables: dict[str, Any]) -> str:
    """Replace ``{{ name }}`` tokens with values; unknown tokens are left as-is."""
    def sub(m: "re.Match[str]") -> str:
        key = m.group(1)
        return str(variables[key]) if key in variables else m.group(0)
    return _TOKEN.sub(sub, template)


def template_vars(template: str) -> list[str]:
    """The distinct variable names a template refers to, in first-seen order."""
    seen: list[str] = []
    for m in _TOKEN.finditer(template):
        if m.group(1) not in seen:
            seen.append(m.group(1))
    return seen


def expand_targets(topology, targets: list[str]):
    """Resolve target selectors to a de-duplicated list of devices.

    A selector is a device name, ``*``/``all``, ``category:<cat>`` or
    ``vendor:<vendor>``.  Only devices that have a CLI session are returned.
    """
    def has_cli(d) -> bool:
        return d.create_cli() is not None

    chosen: list[Any] = []
    seen: set[str] = set()

    def add(d) -> None:
        if d.id not in seen and has_cli(d):
            seen.add(d.id)
            chosen.append(d)

    devs = list(topology.devices.values())
    for sel in targets:
        sel = sel.strip()
        if not sel:
            continue
        if sel in ("*", "all"):
            for d in devs:
                add(d)
        elif sel.startswith("category:"):
            cat = sel.split(":", 1)[1]
            for d in devs:
                if d.category == cat:
                    add(d)
        elif sel.startswith("vendor:"):
            ven = sel.split(":", 1)[1]
            for d in devs:
                if getattr(d, "vendor", "cisco") == ven:
                    add(d)
        else:
            d = topology.find(sel)
            if d is not None:
                add(d)
    return chosen


@dataclass
class JobResult:
    """Outcome of a job on one device."""
    device: str
    ok: bool = True
    changed: bool = False
    output: str = ""
    changes: list[ConfigChange] = field(default_factory=list)
    error: str = ""

    def summary(self) -> str:
        if self.error:
            return f"{self.device}: error ({self.error})"
        state = "changed" if self.changed else "ok (no change)"
        return f"{self.device}: {state}, {len(self.changes)} line(s)"


def _push(dev, lines: list[str], engine, settle_ms: float) -> str:
    """Feed CLI lines to a device, letting each job settle; return the output."""
    s = dev.create_cli()
    if s is None:
        return ""
    out: list[str] = []
    for line in lines:
        if not line.strip():
            continue
        r: list[str] = []
        job = s.execute(line, r.append)
        if job is not None and engine is not None:
            engine.run_until(lambda: job.done)
        out.append("".join(r))
    if engine is not None and settle_ms:
        engine.run(max_time=settle_ms)
    return "".join(out)


# Phrases that mean a device rejected a command, across the vendor dialects.
# Deliberately specific so that Cisco syslog lines (``%SYS-5-CONFIG_I: ...``)
# and ordinary show output are not mistaken for errors.
_ERROR_MARKERS = (
    "invalid input", "ambiguous command", "incomplete command",
    "unrecognized command", "unknown command", "syntax error",
    "bad command name", "no such command", "no such item",
    "expected end of command", "failure:", "error:",
    "detected at '^' marker",
)


def _has_error(output: str) -> bool:
    """Heuristic: did the device reject a line (IOS/Junos/MikroTik/... style)?"""
    low = output.lower()
    return any(m in low for m in _ERROR_MARKERS)


@dataclass
class AutomationJob:
    """A reusable automation job."""
    name: str = "job"
    template: str = ""
    variables: dict[str, Any] = field(default_factory=dict)
    targets: list[str] = field(default_factory=list)

    def lines(self) -> list[str]:
        return render_template(self.template, self.variables).splitlines()

    def dry_run(self, topology) -> list[JobResult]:
        """Preview the job on a throwaway copy of the topology (no side effects)."""
        from ..persistence import topology_from_dict, topology_to_dict
        from ..topology import Topology
        clone = topology_from_dict(topology_to_dict(topology), Topology())
        lines = self.lines()
        results: list[JobResult] = []
        for dev in expand_targets(topology, self.targets):
            cdev = clone.find(dev.name)
            if cdev is None:
                continue
            before = cdev.to_config()
            try:
                output = _push(cdev, lines, clone.engine, 0)
            except Exception as exc:                       # pragma: no cover - defensive
                results.append(JobResult(dev.name, ok=False, error=str(exc)))
                continue
            changes = diff_config(before, cdev.to_config())
            results.append(JobResult(dev.name, ok=not _has_error(output),
                                     changed=bool(changes), output=output, changes=changes))
        return results

    def run(self, topology, settle_ms: float = 2000.0) -> list[JobResult]:
        """Apply the job to the live devices; returns a result per device."""
        from .archive import checkpoint
        lines = self.lines()
        results: list[JobResult] = []
        for dev in expand_targets(topology, self.targets):
            before = copy.deepcopy(dev.to_config())
            checkpoint(dev, f"before {self.name}")
            try:
                output = _push(dev, lines, topology.engine, settle_ms)
            except Exception as exc:                       # pragma: no cover - defensive
                results.append(JobResult(dev.name, ok=False, error=str(exc)))
                continue
            changes = diff_config(before, dev.to_config())
            results.append(JobResult(dev.name, ok=not _has_error(output),
                                     changed=bool(changes), output=output, changes=changes))
        return results

    # -- persistence ---------------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "template": self.template,
                "variables": dict(self.variables), "targets": list(self.targets)}

    @classmethod
    def from_dict(cls, data: dict) -> "AutomationJob":
        return cls(name=data.get("name", "job"), template=data.get("template", ""),
                   variables=dict(data.get("variables", {})), targets=list(data.get("targets", [])))
