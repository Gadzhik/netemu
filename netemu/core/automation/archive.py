"""Per-device configuration archive, rollback, golden config and drift.

Every checkpoint is a copy of the device's vendor-neutral config dict with a
label and a timestamp.  The archive lives on the device (``_config_archive``)
and round-trips through persistence as a plain dict.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
from typing import Any

from .configdiff import ConfigChange, diff_config


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


class ConfigArchive:
    """A rolling list of config checkpoints plus an optional golden config."""

    MAX = 20

    def __init__(self) -> None:
        self.checkpoints: list[dict[str, Any]] = []   # [{"label","time","config"}]
        self.golden: dict | None = None

    # -- checkpoints ---------------------------------------------------------
    def save(self, config: dict, label: str = "") -> dict[str, Any]:
        """Add a checkpoint (a deep copy of *config*) and return it."""
        entry = {"label": label or f"checkpoint-{len(self.checkpoints) + 1}",
                 "time": _now(), "config": copy.deepcopy(config)}
        self.checkpoints.append(entry)
        del self.checkpoints[:-self.MAX]
        return entry

    def get(self, which: int | str) -> dict | None:
        """Return the config dict of a checkpoint by index or by label."""
        if isinstance(which, int):
            if -len(self.checkpoints) <= which < len(self.checkpoints):
                return self.checkpoints[which]["config"]
            return None
        for e in self.checkpoints:
            if e["label"] == which:
                return e["config"]
        return None

    def latest(self) -> dict | None:
        return self.checkpoints[-1]["config"] if self.checkpoints else None

    # -- golden config -------------------------------------------------------
    def set_golden(self, config: dict) -> None:
        self.golden = copy.deepcopy(config)

    # -- persistence ---------------------------------------------------------
    def to_dict(self) -> dict[str, Any] | None:
        if not self.checkpoints and self.golden is None:
            return None
        return {"checkpoints": copy.deepcopy(self.checkpoints),
                "golden": copy.deepcopy(self.golden)}

    @classmethod
    def from_dict(cls, data: dict | None) -> "ConfigArchive":
        a = cls()
        if data:
            a.checkpoints = copy.deepcopy(data.get("checkpoints", []))
            a.golden = copy.deepcopy(data.get("golden"))
        return a


def device_archive(dev) -> ConfigArchive:
    """Return (creating if needed) the archive attached to *dev*."""
    a = getattr(dev, "_config_archive", None)
    if a is None:
        a = ConfigArchive()
        dev._config_archive = a
    return a


def checkpoint(dev, label: str = "") -> dict[str, Any]:
    """Snapshot the device's current running config into its archive."""
    return device_archive(dev).save(dev.to_config(), label)


def rollback(dev, which: int | str = -1) -> bool:
    """Restore a checkpoint onto *dev*.  Returns False if it does not exist."""
    cfg = device_archive(dev).get(which)
    if cfg is None:
        return False
    dev.apply_config(copy.deepcopy(cfg))
    return True


def set_golden(dev, config: dict | None = None) -> None:
    """Mark the given config (or the current running config) as golden."""
    device_archive(dev).set_golden(config if config is not None else dev.to_config())


def drift(dev) -> list[ConfigChange]:
    """Changes from the golden config to the running config (empty if in sync).

    Returns an empty list when no golden config is set.
    """
    a = device_archive(dev)
    if a.golden is None:
        return []
    return diff_config(a.golden, dev.to_config())
