"""Collect published tool definitions for the most-used servers in the public Smithery registry.

    python evals/ecosystem/collect_smithery.py --top 500

Writes one JSON record per server to evals/ecosystem/data/smithery/<name>.json (gitignored: third-party data,
re-fetchable) and an index.json with rank, name, useCount and tool count. Polite: one request at a time with a
pause, a descriptive User-Agent, and cached records are not re-fetched unless --refresh.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.parse
import urllib.request
from pathlib import Path

UA = "tollgate-scan-research/0.2 (+https://github.com/TimothyJAndrus/tollgate-litellm)"
LIST = "https://registry.smithery.ai/servers?page={page}&pageSize={size}"
DETAIL = "https://registry.smithery.ai/servers/{name}"
TOPICS = ["github", "search", "database", "sql", "postgres", "browser", "web", "file", "email", "slack", "notion",
          "google", "calendar", "aws", "cloud", "kubernetes", "docker", "git", "code", "memory", "ai", "llm", "finance",
          "crypto", "weather", "maps", "news", "jira", "linear", "figma", "shopify", "stripe", "payments", "sales",
          "crm", "analytics", "security", "documentation", "docs", "youtube", "twitter", "reddit", "image", "video",
          "pdf", "scrape", "api", "data", "health", "travel", "real estate", "legal", "education", "music"]
OUT = Path(__file__).resolve().parent / "data" / "smithery"


def get(url: str, tries: int = 4):
    for i in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json"})
            with urllib.request.urlopen(req, timeout=30) as r:
                return json.loads(r.read())
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and i < tries - 1:
                time.sleep(2 ** (i + 1))
                continue
            raise
        except (urllib.error.URLError, TimeoutError):
            if i < tries - 1:
                time.sleep(2 ** (i + 1))
                continue
            raise


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--top", type=int, default=500)
    ap.add_argument("--pause", type=float, default=0.4)
    ap.add_argument("--refresh", action="store_true")
    a = ap.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)

    # The list endpoint returns at most 500 entries per query (5 pages of 100, overlapping), and its default order
    # is not by use. So enumerate the default listing plus topic queries, union them, then rank by useCount.
    listing = OUT / "listing.json"
    if listing.exists() and not a.refresh:
        listed = json.loads(listing.read_text())
    else:
        listed = []
        for q in [""] + TOPICS:
            page = 1
            while True:
                url = LIST.format(page=page, size=100) + (f"&q={urllib.parse.quote(q)}" if q else "")
                try:
                    doc = get(url) or {}
                except Exception as e:
                    print(f"  list q={q!r} page {page}: {e}", file=sys.stderr)
                    break
                batch = doc.get("servers") or []
                listed += batch
                total = (doc.get("pagination") or {}).get("totalPages") or page
                time.sleep(a.pause)
                if not batch or page >= total:
                    break
                page += 1
        listing.write_text(json.dumps(listed))
    seen, uniq = set(), []
    for s in listed:
        if s.get("qualifiedName") and s["qualifiedName"] not in seen and not s.get("unlisted"):
            seen.add(s["qualifiedName"])
            uniq.append(s)
    print(f"registry lists {len(uniq)} servers", file=sys.stderr)
    listed = sorted(uniq, key=lambda s: s.get("useCount") or 0, reverse=True)[: a.top]

    index, errors = [], 0
    for rank, s in enumerate(listed, 1):
        name = s["qualifiedName"]
        path = OUT / (urllib.parse.quote(name, safe="") + ".json")
        rec = None
        if path.exists() and not a.refresh:
            rec = json.loads(path.read_text())
        else:
            try:
                rec = get(DETAIL.format(name=urllib.parse.quote(name, safe="/@")))
                rec["_fetched_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                path.write_text(json.dumps(rec, ensure_ascii=False))
            except Exception as e:  # record the miss, keep going
                errors += 1
                print(f"  {rank:4d} {name}: {e}", file=sys.stderr)
            time.sleep(a.pause)
        tools = (rec or {}).get("tools") or []
        index.append({"rank": rank, "name": name, "useCount": s.get("useCount"), "verified": s.get("verified"),
                      "remote": s.get("remote"), "tools": len(tools), "file": path.name if rec else None})
        if rank % 50 == 0:
            print(f"{rank}/{len(listed)} fetched", file=sys.stderr)
    (OUT / "index.json").write_text(json.dumps(index, indent=1))
    n_tools = sum(i["tools"] for i in index)
    print(f"servers: {len(index)}  with tools: {sum(1 for i in index if i['tools'])}  tools: {n_tools}  errors: {errors}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
