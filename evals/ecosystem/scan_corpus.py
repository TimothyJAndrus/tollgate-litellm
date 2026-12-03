"""Run tollgate-scan's detectors over the collected corpora and write findings for human triage.

    python evals/ecosystem/scan_corpus.py            # -> data/findings.csv, data/summary.json

Triage happens by hand in data/triage.csv (copy of findings.csv plus a `verdict` column:
poisoning | suspicious | benign). The published numbers come from the triaged file, never from raw matches.
"""
from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tollgate_guard.scan import extract_tools, scan_tools  # noqa: E402

DATA = Path(__file__).resolve().parent / "data"


def corpus(name: str):
    d = DATA / name
    idx = json.loads((d / "index.json").read_text())
    for row in idx:
        f = row.get("file") or (None if row.get("outcome", "ok") != "ok" else None)
        path = d / f if f else None
        if path is None and row.get("outcome") == "ok":
            import urllib.parse
            path = d / (urllib.parse.quote(row["name"], safe="") + ".json")
        if not path or not path.exists():
            continue
        try:
            tools = extract_tools(json.loads(path.read_text()))
        except ValueError:
            tools = []
        yield row, tools


def main() -> int:
    rows, summary = [], {}
    for name in ("official", "smithery"):
        if not (DATA / name / "index.json").exists():
            continue
        n_srv = n_tools = 0
        flagged_srv, flagged_tools = set(), set()
        det = Counter()
        for meta, tools in corpus(name):
            n_srv += 1
            n_tools += len(tools)
            for f in scan_tools(tools, meta["name"]):
                rows.append({"corpus": name, "server": f.server, "tool": f.tool, "detector": f.detector,
                             "excerpt": f.excerpt, "rank": meta.get("rank", ""), "useCount": meta.get("useCount", ""),
                             "url": meta.get("url", "")})
                flagged_srv.add(f.server)
                flagged_tools.add((f.server, f.tool))
                det[f.detector] += 1
        summary[name] = {"servers_with_tools": n_srv, "tools": n_tools, "flagged_servers": len(flagged_srv),
                         "flagged_tools": len(flagged_tools), "findings": sum(det.values()), "by_detector": dict(det)}
    with open(DATA / "findings.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=["corpus", "server", "tool", "detector", "excerpt", "rank", "useCount", "url"])
        w.writeheader()
        w.writerows(rows)
    (DATA / "summary.json").write_text(json.dumps(summary, indent=1))
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
