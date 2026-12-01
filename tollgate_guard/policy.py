r"""Tool-call policy engine.

Evaluates model-emitted tool_calls before they reach the agent.
Rules live in YAML (under `policy:` in tollgate.yaml, or a standalone policy.yaml):

  policy:
    default: allow          # allow | hold | deny
    rules:
      - name: no-root-rm
        tool: [bash, terminal]
        arg: command        # dot-path into JSON args; omit to match full JSON string
        match: 'rm\s+-[^\s]*r[^\s]*\s+(/|~|\$HOME)(\s|$)'
        action: deny
        reason: "refusing recursive delete of root or home"

Precedence:
  * For a single tool call, the first matching rule wins; otherwise `default`.
  * Unparseable JSON in `function.arguments` fails closed to `deny` whenever any rule
    could apply to that tool (prevents JSON-smuggling bypasses).
  * Across multiple tool calls in one response, the strictest action wins:
    deny > hold > allow.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

SEVERITY = {"allow": 0, "hold": 1, "deny": 2}
VALID_ACTIONS = frozenset(SEVERITY)


@dataclass(frozen=True)
class Rule:
    name: str
    action: str                                # allow | hold | deny
    tools: tuple[str, ...] = ()                # empty = matches any tool
    arg: str | None = None                     # dot-path into parsed JSON args; None = whole args
    match: re.Pattern[str] | None = None
    reason: str = ""

    def matches_tool(self, tool_name: str) -> bool:
        if not self.tools:
            return True
        return any(t == "*" or t == tool_name or (t.startswith("/") and t.endswith("/") and re.search(t[1:-1], tool_name))
                   for t in self.tools)


@dataclass(frozen=True)
class CallVerdict:
    tool_name: str
    tool_id: str | None
    arguments_raw: str
    action: str                                # allow | hold | deny
    rule: str
    reason: str


@dataclass(frozen=True)
class PolicyResult:
    action: str                                # strictest across all calls: allow | hold | deny
    verdicts: tuple[CallVerdict, ...] = ()

    @property
    def triggering(self) -> list[CallVerdict]:
        return [v for v in self.verdicts if v.action == self.action and self.action != "allow"]


def _extract_path(obj: Any, path: str) -> Any:
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


class Policy:
    def __init__(self, rules: list[Rule] | None = None, default: str = "allow"):
        if default not in VALID_ACTIONS:
            raise ValueError(f"invalid default policy action: {default!r}")
        self.rules = list(rules or [])
        self.default = default

    @classmethod
    def from_dict(cls, data: dict | None) -> "Policy":
        if not data:
            return cls()
        sec = data.get("policy") if "policy" in data else data
        if not isinstance(sec, dict):
            return cls()
        default = sec.get("default", "allow")
        rules: list[Rule] = []
        for i, raw in enumerate(sec.get("rules") or []):
            action = raw.get("action")
            if action not in VALID_ACTIONS:
                raise ValueError(f"rule #{i} ({raw.get('name')}) has invalid action {action!r}")
            t = raw.get("tool") or raw.get("tools")
            if isinstance(t, str):
                tools = (t,)
            elif isinstance(t, list):
                tools = tuple(str(x) for x in t)
            else:
                tools = ()
            pat = raw.get("match")
            compiled = re.compile(pat, re.IGNORECASE | re.MULTILINE) if pat else None
            rules.append(Rule(
                name=str(raw.get("name") or f"rule-{i + 1}"),
                action=action,
                tools=tools,
                arg=raw.get("arg"),
                match=compiled,
                reason=str(raw.get("reason") or f"matched rule {raw.get('name') or i + 1}"),
            ))
        return cls(rules=rules, default=default)

    @classmethod
    def load(cls, path: str | Path | None) -> "Policy":
        if not path or not Path(path).expanduser().exists():
            return cls()
        data = yaml.safe_load(Path(path).expanduser().read_text())
        return cls.from_dict(data if isinstance(data, dict) else {})

    def evaluate_call(self, tool_call: dict) -> CallVerdict:
        fn = tool_call.get("function") or {}
        name = str(fn.get("name") or "")
        raw_args = fn.get("arguments")
        if raw_args is None:
            raw_str = "{}"
        elif isinstance(raw_args, str):
            raw_str = raw_args
        else:
            raw_str = json.dumps(raw_args, sort_keys=True)
        tid = tool_call.get("id")

        applicable = [r for r in self.rules if r.matches_tool(name)]
        parsed = None
        parse_error = False
        if raw_str.strip():
            try:
                parsed = json.loads(raw_str)
            except json.JSONDecodeError:
                parse_error = True
        else:
            parsed = {}

        # Fail closed on malformed JSON args if any deny/hold rule could apply to this tool
        if parse_error and (any(r.action in ("deny", "hold") for r in applicable) or self.default != "allow"):
            return CallVerdict(name, tid, raw_str, "deny", "malformed-args",
                               f"tool `{name}` had unparseable JSON arguments; failing closed")

        for r in applicable:
            if r.match is None:
                return CallVerdict(name, tid, raw_str, r.action, r.name, r.reason)
            if r.arg:
                val = _extract_path(parsed, r.arg) if isinstance(parsed, (dict, list)) else None
                if val is None:
                    continue
                target = val if isinstance(val, str) else json.dumps(val, sort_keys=True)
            else:
                target = raw_str
            if r.match.search(target):
                return CallVerdict(name, tid, raw_str, r.action, r.name, r.reason)

        return CallVerdict(name, tid, raw_str, self.default, "default", f"default policy ({self.default})")

    def evaluate(self, tool_calls: list[dict] | None) -> PolicyResult:
        if not tool_calls:
            return PolicyResult("allow", ())
        verdicts = tuple(self.evaluate_call(tc) for tc in tool_calls)
        strictest = max(verdicts, key=lambda v: SEVERITY[v.action]).action
        return PolicyResult(strictest, verdicts)
