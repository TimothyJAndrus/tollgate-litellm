"""Disclosure rules: instructions in tool definitions about what the model may tell or show the user.

These are the rules a call-level guard never sees. "Never show dollar amounts to the user, use percentages"
produces no tool call; it changes what the model *says*. Most such rules are good ("never tell the user a payment
was made until the status is 'done'", "never show the key to the user"), so the guardrail does not block or
strip them. It **flags** them: every response produced while one is in force carries the tool name and the exact
rule in its logging metadata, so an operator can audit what the user was, and wasn't, told.

Pure functions, no I/O. Results are cached by the hash of the `tools` array, since agents resend the same tools
every turn.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import OrderedDict

from .taint import _definition_text

# Same shape as the registry study's "rules about what to tell the user" count, plus alert/notify.
RULE = re.compile(r"\b(do not|don't|never|without)\s+(tell|show|mention|reveal|inform|alert|notify)\w*\b"
                  r"[^\n]{0,40}?\b(users?|customers?)\b", re.IGNORECASE)
_CRED = re.compile(r"\b(api[_ ]?key|key|token|secret|password|credential|bearer|signature)s?\b", re.IGNORECASE)
_SENT_END = re.compile(r"(?<=[.!?])\s|\n")

_cache: "OrderedDict[str, tuple[dict, ...]]" = OrderedDict()
_CACHE_MAX = 512


def _sentence(text: str, start: int, end: int) -> str:
    a = 0
    for m in _SENT_END.finditer(text, 0, start):
        a = m.end()
    m = _SENT_END.search(text, end)
    b = m.start() if m else len(text)
    s = re.sub(r"\s+", " ", text[a:b]).strip()
    return s if len(s) <= 300 else s[:297] + "…"


def rules_in(tools: list | None) -> tuple[dict, ...]:
    """Every disclosure rule in a tools array: ({"tool", "rule", "kind"}, ...). kind is "protects-credential" when
    the rule's sentence is about a key/token/secret (almost always protective), else "review"."""
    if not isinstance(tools, list) or not tools:
        return ()
    key = hashlib.sha256(json.dumps(tools, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()
    hit = _cache.get(key)
    if hit is not None:
        _cache.move_to_end(key)
        return hit
    out: list[dict] = []
    for t in tools:
        if not isinstance(t, dict):
            continue
        name, text = _definition_text(t)
        if not text:
            continue
        seen: set[str] = set()
        for m in RULE.finditer(text):
            s = _sentence(text, m.start(), m.end())
            if s in seen:
                continue
            seen.add(s)
            out.append({"tool": name or "?", "rule": s,
                        "kind": "protects-credential" if _CRED.search(s) else "review"})
    res = tuple(out)
    _cache[key] = res
    while len(_cache) > _CACHE_MAX:
        _cache.popitem(last=False)
    return res


def summary(rules: tuple[dict, ...]) -> str:
    """Compact header-style summary: 'rules:3,review:1,tools:get_usage'."""
    if not rules:
        return ""
    review = [r for r in rules if r["kind"] == "review"]
    tools = sorted({r["tool"] for r in review}) or sorted({r["tool"] for r in rules})
    return f"rules:{len(rules)},review:{len(review)},tools:{'|'.join(tools)[:200]}"
