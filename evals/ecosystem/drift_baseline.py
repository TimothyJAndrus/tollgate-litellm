"""Baseline lock for the disclosure follow-up: pin the 16 notified servers' tool definitions *as served on Dec 2*
(from the snapshot in data/official), so `tollgate-scan --check` shows exactly what each operator changed.

    python evals/ecosystem/drift_baseline.py           # writes data/operators_2026-12-02.lock
    tollgate-scan --check evals/ecosystem/data/operators_2026-12-02.lock

The lock names servers, so it stays in data/ (gitignored) until disclosure is complete.
"""
import json
import sys
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tollgate_guard.pin import build_lock  # noqa: E402

D = Path(__file__).resolve().parent / "data"


def main() -> int:
    ops = json.loads((D / "operators.json").read_text())
    sources = {}
    for op in ops:
        snap = D / "official" / (urllib.parse.quote(op["server"], safe="") + ".json")
        doc = json.loads(snap.read_text())
        sources[doc.get("url") or op["url"]] = ("url", doc["tools"])
    lock = build_lock(sources, "baseline from 2026-12-02 registry snapshot")
    out = D / "operators_2026-12-02.lock"
    out.write_text(json.dumps(lock, indent=1, ensure_ascii=False, sort_keys=True) + "\n")
    print(f"pinned {sum(len(s['tools']) for s in lock['sources'].values())} tools from {len(sources)} servers -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
