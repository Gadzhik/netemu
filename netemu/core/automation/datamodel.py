"""A RESTCONF/NETCONF-like view of a device's configuration.

The vendor-neutral config dict acts as the data model (think YANG tree).  You
can GET a value by path, edit a candidate and commit it back with
``apply_config`` -- the same mental model as NETCONF candidate/commit, and it
works identically for every vendor because it never touches the CLI dialect.

Paths are dotted (the same style :mod:`configdiff` prints), so a path from a
drift report can be fed straight into :func:`get_path`::

    interfaces.Gi0/0.ip
    hostname

A dotted path is used -- rather than RESTCONF's ``/`` -- because interface
names already contain slashes (``Gi0/0``).  Config keys do not contain dots.
"""
from __future__ import annotations

import copy
from typing import Any


class DataModelError(Exception):
    """A path does not resolve, or a commit was rejected."""


def _split(path: str) -> list[str]:
    return [p for p in path.strip(".").split(".") if p != ""]


def get_path(config: dict, path: str) -> Any:
    """Return the value at *path* in *config* (a subtree or a leaf).

    Raises :class:`DataModelError` if the path does not exist.
    """
    node: Any = config
    walked: list[str] = []
    for key in _split(path):
        walked.append(key)
        if isinstance(node, dict) and key in node:
            node = node[key]
        else:
            raise DataModelError(f"no such path: {'/'.join(walked)}")
    return copy.deepcopy(node)


def set_path(config: dict, path: str, value: Any) -> dict:
    """Return a copy of *config* with *path* set to *value* (creating parents).

    This edits a candidate; it does not touch any device.
    """
    parts = _split(path)
    if not parts:
        raise DataModelError("empty path")
    out = copy.deepcopy(config)
    node = out
    for key in parts[:-1]:
        nxt = node.get(key)
        if not isinstance(nxt, dict):
            nxt = {}
            node[key] = nxt
        node = nxt
    node[parts[-1]] = copy.deepcopy(value)
    return out


def delete_path(config: dict, path: str) -> dict:
    """Return a copy of *config* with the leaf/subtree at *path* removed."""
    parts = _split(path)
    if not parts:
        raise DataModelError("empty path")
    out = copy.deepcopy(config)
    node = out
    for key in parts[:-1]:
        nxt = node.get(key) if isinstance(node, dict) else None
        if not isinstance(nxt, dict):
            return out
        node = nxt
    node.pop(parts[-1], None)
    return out


def data_model(dev) -> dict:
    """The device's current configuration as a plain data-model dict."""
    return dev.to_config()


def commit(dev, candidate: dict) -> None:
    """Apply an edited candidate config back onto the device."""
    try:
        dev.apply_config(copy.deepcopy(candidate))
    except Exception as exc:                               # pragma: no cover - defensive
        raise DataModelError(str(exc)) from exc
