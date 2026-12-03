"""Corpus statistics for the registry report: size, duplication, definition weight, and how much definition text
is addressed to the model as instructions. Reads data/official (gitignored); writes data/stats.json."""
from __future__ import annotations

import json
import re
import statistics
import sys
import urllib.parse
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tollgate_guard.scan import normalize  # noqa: E402
from tollgate_guard.taint import _definition_text  # noqa: E402

D = Path(__file__).resolve().parent / "data"
IMPERATIVE = re.compile(r"\b(you must|must not|never|do not|don't|always|important:|<important>)\b", re.I)
ABOUT_USER = re.compile(r"\b(never|do not|don't|without)\s+(tell|show|mention|reveal|inform)\w*\b[^\n]{0,40}\b(user|customer)\b", re.I)


def main() -> int:
    idx = json.loads((D / "official" / "index.json").read_text())
    outcomes = Counter(r["outcome"] if r["outcome"] in ("ok", "auth", "error") else "http-other" for r in idx)
    outcomes["rate_limited_429"] = sum(1 for r in idx if r["outcome"] == "http-429")
    per_server_chars, tools_n = [], []
    n_tools = n_imp = n_user = 0
    for r in idx:
        if r["outcome"] != "ok":
            continue
        p = D / "official" / (urllib.parse.quote(r["name"], safe="") + ".json")
        if not p.exists():
            continue
        tools = json.loads(p.read_text())["tools"]
        tools_n.append(len(tools))
        chars = 0
        for t in tools:
            nt = normalize(t)
            chars += len(json.dumps(nt["function"], ensure_ascii=False))
            _, text = _definition_text(nt)
            n_tools += 1
            n_imp += bool(IMPERATIVE.search(text))
            n_user += bool(ABOUT_USER.search(text))
        per_server_chars.append(chars)
    q = statistics.quantiles(per_server_chars, n=100)
    tq = statistics.quantiles(tools_n, n=100)
    out = {
        "endpoints": len(idx), "outcomes": dict(outcomes), "servers_ok": len(tools_n), "tools": n_tools,
        "tools_per_server": {"median": statistics.median(tools_n), "p90": tq[89], "p99": tq[98], "max": max(tools_n)},
        "definition_tokens_per_server_est": {"median": statistics.median(per_server_chars) // 4, "p90": int(q[89]) // 4,
                                             "p99": int(q[98]) // 4, "max": max(per_server_chars) // 4},
        "tools_with_imperative_text": n_imp, "tools_with_rules_about_what_to_tell_the_user": n_user,
    }
    (D / "stats.json").write_text(json.dumps(out, indent=1))
    print(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
