"""Ask every remote server in the official MCP Registry for the tool definitions it serves *today*.

    python evals/ecosystem/collect_official.py

Only `initialize` and `tools/list` are sent: no tool is called, no code is downloaded or run, and no credentials
are used, so servers that need auth are recorded as such and skipped. Results go to
evals/ecosystem/data/official/ (gitignored): one JSON file per server that answered, plus index.json with the
outcome for every endpoint.
"""
from __future__ import annotations

import concurrent.futures as cf
import json
import sys
import time
import urllib.error
import urllib.parse
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tollgate_guard.scan import _http_json, fetch_mcp_tools  # noqa: E402

REG = "https://registry.modelcontextprotocol.io/v0/servers?limit=100"
OUT = Path(__file__).resolve().parent / "data" / "official"


def list_registry() -> list[dict]:
    out, cursor = [], None
    while True:
        url = REG + (f"&cursor={urllib.parse.quote(cursor)}" if cursor else "")
        doc, _ = _http_json(url)
        out += doc.get("servers") or []
        cursor = (doc.get("metadata") or {}).get("nextCursor")
        if not cursor:
            return out
        time.sleep(0.2)


def endpoints(entries: list[dict]) -> list[tuple[str, str]]:
    """(server name, streamable-http URL) for the latest version of each server; URL templates skipped."""
    seen: dict[str, str] = {}
    for e in entries:
        meta = (e.get("_meta") or {}).get("io.modelcontextprotocol.registry/official") or {}
        if not meta.get("isLatest") or meta.get("status", "active") != "active":
            continue
        srv = e.get("server") or {}
        for r in srv.get("remotes") or []:
            url = r.get("url") or ""
            if r.get("type") == "streamable-http" and url.startswith("https://") and "{" not in url:
                seen.setdefault(srv.get("name"), url)
                break
    return sorted(seen.items())


def probe(item: tuple[str, str]) -> dict:
    name, url = item
    rec = {"name": name, "url": url}
    try:
        tools = fetch_mcp_tools(url)
        rec.update(outcome="ok", tools=len(tools))
        (OUT / (urllib.parse.quote(name, safe="") + ".json")).write_text(
            json.dumps({"name": name, "url": url, "fetched_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "tools": tools}, ensure_ascii=False))
    except urllib.error.HTTPError as e:
        rec.update(outcome="auth" if e.code in (401, 403) else f"http-{e.code}")
    except Exception as e:  # timeouts, TLS, non-MCP answers
        rec.update(outcome="error", error=f"{type(e).__name__}: {str(e)[:120]}")
    return rec


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    entries = list_registry()
    eps = endpoints(entries)
    print(f"registry entries: {len(entries)}  latest remote streamable-http servers: {len(eps)}", file=sys.stderr)
    results = []
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        for i, r in enumerate(ex.map(probe, eps), 1):
            results.append(r)
            if i % 100 == 0:
                print(f"{i}/{len(eps)}", file=sys.stderr)
    (OUT / "index.json").write_text(json.dumps(results, indent=1))
    from collections import Counter
    c = Counter(r["outcome"] for r in results)
    print(f"servers: {len(results)}  outcomes: {dict(c)}  tools: {sum(r.get('tools', 0) for r in results)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
