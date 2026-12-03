"""Pin tool definitions and detect when they change.

A scan tells you a definition is clean *today*. MCP servers can change their tool definitions at any time with no
version bump and no notice to the client (a "rug pull": approve a harmless tool, then swap the text). Pinning
records a fingerprint plus the full text of every definition you reviewed. Checking re-fetches them and reports
what was added, removed or rewritten, with a diff, and which new findings the change introduced.

    tollgate-scan --pin tools.lock --url https://host/mcp     # review once, then pin
    tollgate-scan --check tools.lock                          # later / in CI: re-fetch every pinned source

The lock is plain JSON with the full definitions in it, so commit it: a pull request that updates the lock *is* the
human review of the new text.
"""
from __future__ import annotations

import difflib
import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any

LOCK_VERSION = 1


def canonical(tool: dict) -> dict:
    """The parts of a definition the model reads: name, description, parameter schema. Normalized shape."""
    from .scan import normalize  # local import: scan imports this module
    fn = (normalize(tool) or {}).get("function", {})
    return {"name": fn.get("name"), "description": fn.get("description"), "parameters": fn.get("parameters")}


def fingerprint(defn: dict) -> str:
    blob = json.dumps(defn, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _keyed(tools: list[dict]) -> dict[str, dict]:
    """name -> canonical definition. Duplicate names (it happens) get #2, #3 so neither silently wins."""
    out: dict[str, dict] = {}
    for t in tools:
        d = canonical(t)
        base = str(d.get("name") or "?")
        k, n = base, 1
        while k in out:
            n += 1
            k = f"{base}#{n}"
        out[k] = d
    return out


def build_lock(sources: dict[str, tuple[str, list[dict]]], tool_version: str = "") -> dict:
    """sources: key -> (kind, tools). kind is 'url' | 'smithery' | 'file', so --check can re-fetch by itself."""
    lock: dict[str, Any] = {"lock_version": LOCK_VERSION, "created": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                            "generator": f"tollgate-scan {tool_version}".strip(), "sources": {}}
    for key, (kind, tools) in sources.items():
        lock["sources"][key] = {"kind": kind, "tools": {
            name: {"fingerprint": fingerprint(d), "definition": d} for name, d in _keyed(tools).items()}}
    return lock


def load_lock(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        lock = json.load(f)
    if not isinstance(lock, dict) or lock.get("lock_version") != LOCK_VERSION or "sources" not in lock:
        raise ValueError(f"{path}: not a tollgate-scan lock file (lock_version {LOCK_VERSION})")
    return lock


@dataclass
class SourceDrift:
    source: str
    status: str = "unchanged"            # unchanged | changed | unreachable | new-source
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    changed: list[str] = field(default_factory=list)
    diffs: dict[str, str] = field(default_factory=dict)
    error: str = ""

    @property
    def drifted(self) -> bool:
        return self.status != "unchanged"


def _pretty(d: dict) -> list[str]:
    return json.dumps(d, indent=2, sort_keys=True, ensure_ascii=False).splitlines()


def diff_source(source: str, pinned: dict | None, tools: list[dict] | None, error: str = "") -> SourceDrift:
    sd = SourceDrift(source)
    if tools is None:
        sd.status, sd.error = "unreachable", error
        return sd
    now = _keyed(tools)
    if pinned is None:
        sd.status, sd.added = "new-source", sorted(now)
        return sd
    old = pinned.get("tools", {})
    sd.added = sorted(set(now) - set(old))
    sd.removed = sorted(set(old) - set(now))
    for name in sorted(set(now) & set(old)):
        if fingerprint(now[name]) != old[name].get("fingerprint"):
            sd.changed.append(name)
            sd.diffs[name] = "\n".join(difflib.unified_diff(
                _pretty(old[name].get("definition", {})), _pretty(now[name]),
                f"pinned/{name}", f"current/{name}", lineterm="", n=1))
    if sd.added or sd.removed or sd.changed:
        sd.status = "changed"
    return sd


def render_drift(drifts: list[SourceDrift]) -> str:
    moved = [d for d in drifts if d.drifted]
    lines = [f"{len(drifts)} pinned source(s) checked: {len(moved)} changed."]
    for d in drifts:
        if not d.drifted:
            lines.append(f"  = {d.source}: unchanged")
            continue
        if d.status == "unreachable":
            lines.append(f"  ! {d.source}: UNREACHABLE ({d.error}). The pinned tools could not be verified.")
            continue
        head = "NEW SOURCE (not in lock)" if d.status == "new-source" else "CHANGED"
        bits = [f"+{len(d.added)} added" if d.added else "", f"-{len(d.removed)} removed" if d.removed else "",
                f"~{len(d.changed)} rewritten" if d.changed else ""]
        lines.append(f"  ~ {d.source}: {head}: " + ", ".join(b for b in bits if b))
        for n in d.added:
            lines.append(f"      + {n}")
        for n in d.removed:
            lines.append(f"      - {n}")
        for n in d.changed:
            lines.append(f"      ~ {n}")
            lines += ["          " + ln for ln in d.diffs[n].splitlines()[2:]]  # drop the ---/+++ header
    return "\n".join(lines)
