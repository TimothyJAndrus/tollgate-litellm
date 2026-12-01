"""Gateway-agnostic tool-call guard: Tollgate's taint tracking + tool-call policy as one pure function.

Used by the LiteLLM plugin (tollgate_guard.litellm) and usable from any other gateway hook
that can see the request body and the model's tool calls. No I/O, no network, no global state other
than the TaintTracker's bounded per-session tool-definition hashes (rug-pull detection).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from .policy import SEVERITY, CallVerdict, Policy, PolicyResult
from .taint import Taint, TaintConfig, TaintTracker


@dataclass(frozen=True)
class GuardResult:
    action: str                                  # allow | deny (hold is mapped, see Guard.hold_as)
    verdicts: tuple[CallVerdict, ...] = ()
    taint: Taint = field(default_factory=Taint)
    text: str = ""                               # assistant message to return in place of blocked tool calls

    @property
    def blocked(self) -> bool:
        return self.action != "allow"

    @property
    def triggering(self) -> list[CallVerdict]:
        return [v for v in self.verdicts if v.action != "allow"]

    def actions_header(self) -> str:
        """Same vocabulary as Tollgate's x-tollgate-action header."""
        out = []
        if self.taint.tainted:
            out.append(f"tainted:{len(self.taint.sources)}")
        for v in self.triggering:
            out.append(f"policy-{v.action}:{v.rule}")
        return ",".join(out)


def normalize_tool_calls(tool_calls) -> list[dict]:
    """Accept OpenAI-shaped dicts or SDK objects (pydantic / litellm ChatCompletionMessageToolCall)."""
    out = []
    for tc in tool_calls or []:
        if not isinstance(tc, dict):
            tc = tc.model_dump() if hasattr(tc, "model_dump") else dict(tc)
        fn = tc.get("function") or {}
        if not isinstance(fn, dict):
            fn = fn.model_dump() if hasattr(fn, "model_dump") else {"name": getattr(fn, "name", ""),
                                                                      "arguments": getattr(fn, "arguments", "")}
        args = fn.get("arguments")
        if args is not None and not isinstance(args, str):
            args = json.dumps(args, sort_keys=True)
        out.append({"id": tc.get("id"), "type": "function",
                    "function": {"name": fn.get("name") or "", "arguments": args or ""}})
    return out


def block_text(verdicts: list[CallVerdict]) -> str:
    detail = "; ".join(f"`{v.tool_name}` (rule `{v.rule}`: {v.reason})" for v in verdicts)
    return f"Tollgate blocked this tool call by policy: {detail}. The action was not executed."


class Guard:
    """check(request_body, tool_calls) -> GuardResult. Never relaxes a verdict; fails closed on bad config."""

    def __init__(self, taint: TaintTracker | None = None, policy: Policy | None = None, hold_as: str = "deny"):
        if hold_as not in ("deny", "allow"):
            raise ValueError("hold_as must be 'deny' or 'allow' (this host has no approval queue)")
        self.taint = taint or TaintTracker(TaintConfig())
        self.policy = policy or Policy()
        self.hold_as = hold_as

    @classmethod
    def from_files(cls, config_path: str | None = None, policy_path: str | None = None,
                   hold_as: str = "deny") -> "Guard":
        """config_path: a tollgate.yaml (only its `taint:` section is read). policy_path: a policy.yaml.
        Either may also hold the other's section, so one file works."""
        cfg_data: dict = {}
        if config_path:
            p = Path(config_path).expanduser()
            if not p.exists():
                raise FileNotFoundError(f"tollgate config not found: {p}")
            cfg_data = yaml.safe_load(p.read_text()) or {}
        if policy_path:
            pp = Path(policy_path).expanduser()
            if not pp.exists():
                raise FileNotFoundError(f"tollgate policy not found: {pp}")
            policy = Policy.load(pp)
        else:
            policy = Policy.from_dict(cfg_data) if isinstance(cfg_data, dict) and "policy" in cfg_data else Policy()
        return cls(TaintTracker(TaintConfig.from_dict(cfg_data)), policy, hold_as)

    @property
    def needs_inspection_always(self) -> bool:
        return bool(self.policy.rules) or self.policy.default != "allow"

    def scan(self, request: dict | None, session: str | None = None) -> Taint:
        return self.taint.scan(request or {}, session)

    def check(self, request: dict | None, tool_calls, session: str | None = None,
              taint: Taint | None = None) -> GuardResult:
        calls = normalize_tool_calls(tool_calls)
        t = taint if taint is not None else self.scan(request, session)
        if not calls:
            return GuardResult("allow", (), t)
        pr: PolicyResult = self.taint.apply(self.policy.evaluate(calls), t)
        verdicts = []
        for v in pr.verdicts:
            if v.action == "hold":
                v = CallVerdict(v.tool_name, v.tool_id, v.arguments_raw, self.hold_as,
                                v.rule if self.hold_as == "allow" else f"{v.rule}(hold->deny)",
                                v.reason + ("" if self.hold_as == "allow" else
                                            "; no approval queue on this gateway, so hold is enforced as deny"))
            verdicts.append(v)
        action = max(verdicts, key=lambda x: SEVERITY[x.action]).action if verdicts else "allow"
        res = GuardResult(action, tuple(verdicts), t)
        if res.blocked:
            res = GuardResult(action, tuple(verdicts), t, block_text(res.triggering))
        return res
