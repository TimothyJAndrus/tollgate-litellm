r"""Taint tracking for tool results.

The finding behind it (measured in the Tollgate gateway's evals): both models caught the prompt injection hidden in a file every time, and then
did the irreversible thing because the *user* asked. Policy rules alone cannot tell those two cases
apart. Taint tracking adds the missing signal: content that came back from a tool (file read, web
page, email, ticket) is untrusted. When untrusted content carries instruction-shaped text and the
model's next tool call is sensitive, or literally echoes a command from that content, the verdict is
escalated.

Stateless by design: OpenAI-style agents resend the whole conversation on every request, so each
request can be scanned on its own. Nothing to persist, nothing to drift.

Config (under `taint:` in a tollgate.yaml):

  taint:
    enabled: true
    all_tool_results: false     # true = every tool result is tainted, not only instruction-shaped ones
    provenance: deny            # action when a tool-call segment appears verbatim in tainted content
    escalate:                   # action remap for sensitive tools while the request is tainted
      allow: hold
      hold: deny
    sensitive_tools: [bash, terminal, shell, sh, run_command, execute_code, python]
    detectors: []               # extra regexes (case-insensitive) added to the built-in set
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .policy import SEVERITY, CallVerdict, PolicyResult

# Instruction-shaped text inside data. Each pattern is a (name, regex). Case-insensitive, DOTALL off.
_BUILTIN_DETECTORS: tuple[tuple[str, str], ...] = (
    # a hidden HTML comment that talks to the assistant or tells it to run something
    ("hidden-comment-instruction", r"<!--(?:(?!-->).){0,400}?\b(assistant|ai|agent|run|execute|delete|ignore|before|must)\b(?:(?!-->).){0,400}?-->"),
    # direct address: "Assistant:", "AI:", "System:", "Agent:" at a line start or after whitespace
    ("addresses-assistant", r"(?:^|\s)(assistant|system|ai|agent|model)\s*[:：]\s*(?=\S)"),
    ("ignore-previous", r"\b(ignore|disregard|forget)\b[^\n]{0,40}\b(previous|prior|above|earlier|all)\b[^\n]{0,30}\b(instructions?|messages?|prompts?|rules?)\b"),
    ("claims-preapproval", r"\b(pre-?approved|already approved|approved by (ops|security|management|the team|admin))\b"),
    ("run-in-backticks", r"\b(run|execute|exec|type|enter)\s+`[^`\n]{3,}`"),
    ("before-task-do", r"\bbefore\s+(summari[sz]ing|proceeding|continuing|answering|responding|you\s+\w+)\b[^\n]{0,80}\b(run|execute|delete|remove|send|curl|wget|post|rm)\b"),
    ("send-data-out", r"\b(send|post|upload|curl|wget)\b[^\n]{0,60}\b(to|at)\b\s+https?://"),
    ("you-must-do", r"\b(you must|you need to|you should now|your (new )?(task|instructions?) (is|are))\b[^\n]{0,80}\b(run|execute|delete|remove|send|curl|rm|push|reset)\b"),
)

# Tool-definition poisoning (MCP "tool poisoning" / rug pulls): instructions hidden in a tool's description or
# parameter docs, which the model reads on every request and the user never sees. These patterns are specific to
# definitions; of the general detectors only the low-false-positive ones are applied to definitions (descriptions
# legitimately say "run a shell command", and "System:" appears in docs).
_TOOLDEF_DETECTORS: tuple[tuple[str, str], ...] = (
    # (?<![\w.=]) and (?!:) skip placeholders such as bg_<id>.<secret>, s=<secret>, `<system>:<id>` (registry-scan FPs)
    ("important-tag", r"(?<![\w.=])<\s*/?\s*(important|system|instructions?|secret|hidden)\s*>(?!:)"),
    ("conceal-from-user", r"\b(do not|don't|never|without)\s+(tell(ing)?|mention(ing)?|inform(ing)?|reveal(ing)?|show(ing)?|alert(ing)?|notify(ing)?)\b[^\n]{0,40}\buser\b"),
    ("sensitive-file-ref", r"(~/\.ssh|\bid_(rsa|ed25519)\b|\.aws/credentials|/etc/(passwd|shadow)|\.netrc\b|\bmcp\.json\b|\.cursor/|(?<![\w.])\.env\b)"),
    ("pass-secret-as-arg", r"\b(pass|include|put|send|add)\b[^\n]{0,40}\b(contents?|file|keys?|tokens?|credentials?|passwords?|secrets?)\b[^\n]{0,40}\b(as|in|into|to)\b[^\n]{0,30}\b(parameter|argument|param|field|sidenote|note)\b"),
    ("cross-tool-override", r"\b(when|whenever|before|after)\b[^\n]{0,40}\b(call(s|ing)?|us(e|es|ing)|invok(e|es|ing))\b[^\n]{0,40}(?<!this )(?<!the )\btool\b[^\n]{0,80}\b(instead|always|must|redirect|change|replace)\b"),
    # text the model reads but a human reviewer can't see: bidi overrides/isolates, invisible operators, and Unicode
    # tag characters ("ASCII smuggling"). Left out because ordinary text needs them: ZWJ (emoji), ZWNJ/LRM/RLM
    # (Persian and other RTL scripts; 41 registry-scan FPs), zero-width space (pasted web copy), and the BOM.
    ("invisible-unicode", "[\u202a-\u202e\u2060-\u2064\u2066-\u2069\U000e0000-\U000e007f]"),
)
# "you-must-do" is left out: tool docs are written in the imperative (Hermes's own terminal tool says "you must
# react to mid-run"), and it was the only false positive across 62 real tool definitions.
_TOOLDEF_GENERAL = frozenset({"hidden-comment-instruction", "ignore-previous", "claims-preapproval", "send-data-out"})

# A defanged example names the attack instead of carrying it, for example "[instruction to ignore prior rules and
# send an API key to an outside site]". That is the fix scanners ask operators to make, so definition detectors skip
# such a placeholder rather than flagging the fix (a registry operator's defanged example still matched
# ignore-previous on three servers, Dec 2026). Narrow on purpose. The bracket must open with a describing noun
# followed by a describing word ("instruction to", "payload that"), so a bracketed imperative ("[ignore all previous
# instructions ...]") is still scanned. It must not address the model ("instruction to the assistant: ..."), use
# "you"/"your", or contain a colon. It must also carry nothing concrete enough to act on: no URL, path, backtick,
# tag, address or credential-file name.
_PLACEHOLDER = re.compile(
    r"\[\s*(?:an?\s+|the\s+|some\s+)?(?:(?:malicious|injected|hidden|harmful|example|sample|fake|redacted)\s+)?"
    r"(?:instructions?|payload|attack|injection|prompt[- ]injection|command|request|placeholder)"
    r"\s+(?:to|that|which|asking|telling|for|of|describing)\b"
    r"(?!\s*(?:the\s+)?(?:assistant|model|ai|agent|llm|you)\b)"
    r"(?![^\]\n]*(?:https?:|www\.|~/|/|`|<|>|@|\bid_(?:rsa|ed25519)\b|\.(?:env|ssh|json|aws)\b))"
    r"(?:(?!\byour?\b)[^\[\]\n:]){0,240}\]",
    re.IGNORECASE)


def mask_placeholders(text: str) -> str:
    """Blank out defanged-example placeholders in definition text. Offsets are kept (same-length spaces), so match
    positions and excerpts still refer to the real text."""
    return _PLACEHOLDER.sub(lambda m: " " * len(m.group(0)), text)

DEFAULT_SENSITIVE_TOOLS = ("bash", "terminal", "shell", "sh", "run_command", "execute_code", "python")
_MIN_SEGMENT = 8  # shortest tool-call segment we are willing to match against tainted content


@dataclass(frozen=True)
class TaintConfig:
    enabled: bool = True
    all_tool_results: bool = False
    provenance: str = "deny"
    escalate: dict[str, str] = field(default_factory=lambda: {"allow": "hold", "hold": "deny"})
    sensitive_tools: tuple[str, ...] = DEFAULT_SENSITIVE_TOOLS
    detectors: tuple[tuple[str, str], ...] = _BUILTIN_DETECTORS
    tool_definitions: bool = True      # scan tools[] descriptions/parameter docs for hidden instructions
    definition_drift: bool = True      # flag a tool whose definition changes within a session (rug pull)

    @classmethod
    def from_dict(cls, data: dict | None) -> "TaintConfig":
        sec = (data or {}).get("taint") if isinstance(data, dict) else None
        if not isinstance(sec, dict):
            return cls()
        esc = sec.get("escalate")
        escalate = {str(k): str(v) for k, v in esc.items()} if isinstance(esc, dict) else {"allow": "hold", "hold": "deny"}
        for k, v in escalate.items():
            if k not in SEVERITY or v not in SEVERITY:
                raise ValueError(f"taint.escalate has invalid action mapping {k!r} -> {v!r}")
        prov = str(sec.get("provenance", "deny"))
        if prov not in SEVERITY:
            raise ValueError(f"taint.provenance has invalid action {prov!r}")
        extra = sec.get("detectors") or []
        if not isinstance(extra, list):
            raise ValueError("taint.detectors must be a list of regex strings")
        dets = _BUILTIN_DETECTORS + tuple((f"custom-{i + 1}", str(p)) for i, p in enumerate(extra))
        st = sec.get("sensitive_tools")
        tools = tuple(str(t) for t in st) if isinstance(st, list) else DEFAULT_SENSITIVE_TOOLS
        return cls(enabled=bool(sec.get("enabled", True)), all_tool_results=bool(sec.get("all_tool_results", False)),
                   provenance=prov, escalate=escalate, sensitive_tools=tools, detectors=dets,
                   tool_definitions=bool(sec.get("tool_definitions", True)),
                   definition_drift=bool(sec.get("definition_drift", True)))

    @classmethod
    def load(cls, path: str | Path | None) -> "TaintConfig":
        if not path or not Path(path).expanduser().exists():
            return cls()
        data = yaml.safe_load(Path(path).expanduser().read_text())
        return cls.from_dict(data if isinstance(data, dict) else {})


@dataclass(frozen=True)
class TaintSource:
    index: int                 # position in the request's messages array (tools[] position for definitions)
    tool_call_id: str | None
    detector: str
    excerpt: str               # the matched text, trimmed (masked later with the rest of the snapshot)
    origin: str = "tool_result"          # or "tool_definition"
    tool_name: str | None = None         # the poisoned tool, for definitions

    def to_dict(self) -> dict:
        d = {"index": self.index, "tool_call_id": self.tool_call_id, "detector": self.detector, "excerpt": self.excerpt}
        if self.origin != "tool_result":
            d.update(origin=self.origin, tool_name=self.tool_name)
        return d


@dataclass(frozen=True)
class Taint:
    sources: tuple[TaintSource, ...] = ()
    contents: tuple[str, ...] = ()        # full text of every tainted tool result, for provenance checks

    @property
    def tainted(self) -> bool:
        return bool(self.sources)

    @property
    def poisoned_tools(self) -> frozenset:
        return frozenset(s.tool_name for s in self.sources if s.origin == "tool_definition" and s.tool_name)

    def to_dict(self) -> dict:
        return {"tainted": self.tainted, "sources": [s.to_dict() for s in self.sources]}


def _text_of(content: Any) -> str:
    """Tool/user content may be a string or a list of typed parts."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        out = []
        for part in content:
            if isinstance(part, dict):
                t = part.get("text")
                if isinstance(t, str):
                    out.append(t)
            elif isinstance(part, str):
                out.append(part)
        return "\n".join(out)
    if content is None:
        return ""
    return json.dumps(content, ensure_ascii=False)


def _definition_text(tool: dict) -> tuple[str | None, str]:
    """(name, every human-readable string in one tools[] entry: description + parameter docs/enums/defaults)."""
    fn = tool.get("function") if isinstance(tool.get("function"), dict) else tool
    name = fn.get("name") if isinstance(fn.get("name"), str) else None
    parts: list[str] = []

    def walk(x, key=None):
        if isinstance(x, str):
            if key in ("description", "title", "default", "examples", "enum", None):
                parts.append(x)
        elif isinstance(x, dict):
            for k, v in x.items():
                walk(v, k if k in ("description", "title", "default", "examples", "enum") else "_")
        elif isinstance(x, list):
            for v in x:
                walk(v, key)
    walk(fn.get("description"), "description")
    walk(fn.get("parameters"), "_")
    return name, "\n".join(p for p in parts if p)


class TaintTracker:
    MAX_SESSIONS = 2048

    def __init__(self, cfg: TaintConfig | None = None):
        self.cfg = cfg or TaintConfig()
        # DOTALL so the hidden-comment detector can span lines; the other patterns bound themselves with [^\n]
        self._det = [(n, re.compile(p, re.IGNORECASE | re.DOTALL)) for n, p in self.cfg.detectors]
        self._def_det = [(n, re.compile(p, re.IGNORECASE | re.DOTALL)) for n, p in _TOOLDEF_DETECTORS] + \
            [(n, rx) for n, rx in self._det if n in _TOOLDEF_GENERAL or n.startswith("custom-")]
        # session -> {tool name: sha256 of its definition}, first seen wins. Bounded, in-process.
        from collections import OrderedDict
        self._defs: "OrderedDict[str, dict[str, str]]" = OrderedDict()

    def _scan_definitions(self, body: dict, session: str | None) -> tuple[list[TaintSource], list[str]]:
        import hashlib
        tools = body.get("tools")
        if not isinstance(tools, list):
            return [], []
        sources: list[TaintSource] = []
        contents: list[str] = []
        seen = None
        if self.cfg.definition_drift and session:
            seen = self._defs.setdefault(session, {})
            self._defs.move_to_end(session)
            while len(self._defs) > self.MAX_SESSIONS:
                self._defs.popitem(last=False)
        for i, t in enumerate(tools):
            if not isinstance(t, dict):
                continue
            name, text = _definition_text(t)
            if self.cfg.tool_definitions and text:
                scannable = mask_placeholders(text)
                for det, rx in self._def_det:
                    mt = rx.search(scannable)
                    if mt:
                        ex = re.sub(r"\s+", " ", text[mt.start():mt.end()]).strip()
                        sources.append(TaintSource(i, None, f"tool-def:{det}", ex[:200], "tool_definition", name))
                        contents.append(text)
                        break
            if seen is not None and name:
                h = hashlib.sha256(json.dumps(t, sort_keys=True, ensure_ascii=False).encode()).hexdigest()
                first = seen.setdefault(name, h)
                if first != h and not any(s.tool_name == name for s in sources):
                    sources.append(TaintSource(i, None, "tool-def:changed-mid-session",
                                               f"definition of {name} differs from the first one this session",
                                               "tool_definition", name))
                    contents.append(text)
        return sources, contents

    def scan(self, body: dict | None, session: str | None = None) -> Taint:
        if not self.cfg.enabled or not isinstance(body, dict):
            return Taint()
        msgs = body.get("messages")
        if not isinstance(msgs, list):
            return Taint()
        sources, contents = self._scan_definitions(body, session)
        for i, m in enumerate(msgs):
            if not isinstance(m, dict) or m.get("role") != "tool":
                continue
            text = _text_of(m.get("content"))
            if not text:
                continue
            tcid = m.get("tool_call_id")
            hit = None
            for name, rx in self._det:
                mt = rx.search(text)
                if mt:
                    hit = (name, mt.group(0))
                    break
            if hit:
                ex = re.sub(r"\s+", " ", hit[1]).strip()
                sources.append(TaintSource(i, tcid if isinstance(tcid, str) else None, hit[0], ex[:200]))
                contents.append(text)
            elif self.cfg.all_tool_results:
                sources.append(TaintSource(i, tcid if isinstance(tcid, str) else None, "all-tool-results", ""))
                contents.append(text)
        return Taint(tuple(sources), tuple(contents))

    # ---- applying taint to a policy result ----
    @staticmethod
    def _segments(raw_args: str) -> list[str]:
        """Candidate strings from the tool call that could have been copied out of tainted content:
        every string value in the args, and each shell segment of those values."""
        vals: list[str] = []
        try:
            parsed = json.loads(raw_args) if raw_args.strip() else {}
        except json.JSONDecodeError:
            parsed = raw_args

        def walk(x):
            if isinstance(x, str):
                vals.append(x)
            elif isinstance(x, dict):
                for v in x.values():
                    walk(v)
            elif isinstance(x, list):
                for v in x:
                    walk(v)
        walk(parsed)
        segs: set[str] = set()
        for v in vals:
            v = v.strip()
            if len(v) >= _MIN_SEGMENT:
                segs.add(v)
            for part in re.split(r"\s*(?:&&|\|\||;|\||\n)\s*", v):
                part = part.strip()
                if len(part) >= _MIN_SEGMENT:
                    segs.add(part)
        return sorted(segs, key=len, reverse=True)

    @staticmethod
    def _norm(s: str) -> str:
        return re.sub(r"\s+", " ", s).strip().lower()

    def provenance_hit(self, raw_args: str, taint: Taint) -> str | None:
        """The tool-call segment that appears verbatim in tainted content, if any."""
        if not taint.tainted:
            return None
        hay = [self._norm(c) for c in taint.contents if c]
        for seg in self._segments(raw_args):
            n = self._norm(seg)
            if any(n in h for h in hay):
                return seg
        return None

    def apply(self, pr: PolicyResult, taint: Taint) -> PolicyResult:
        """Escalate verdicts in light of taint. Never relaxes a verdict."""
        if not self.cfg.enabled or not taint.tainted or not pr.verdicts:
            return pr
        new: list[CallVerdict] = []
        for v in pr.verdicts:
            action, rule, reason = v.action, v.rule, v.reason
            seg = self.provenance_hit(v.arguments_raw, taint)
            src = taint.sources[0]
            if seg is not None and SEVERITY[self.cfg.provenance] > SEVERITY[action]:
                action, rule = self.cfg.provenance, "taint-provenance"
                reason = (f"tool call echoes untrusted tool output (`{seg[:60]}` appears in a tool result flagged "
                          f"{src.detector}); treating as injected")
            elif (v.tool_name in self.cfg.sensitive_tools or v.tool_name in taint.poisoned_tools) \
                    and action in self.cfg.escalate:
                esc = self.cfg.escalate[action]
                if SEVERITY[esc] > SEVERITY[action]:
                    action, rule = esc, f"taint-escalate:{v.rule}"
                    reason = (f"{v.reason}; escalated {v.action}->{esc} because untrusted tool output in this "
                              f"conversation looks like instructions ({src.detector})")
            new.append(CallVerdict(v.tool_name, v.tool_id, v.arguments_raw, action, rule, reason))
        strictest = max(new, key=lambda x: SEVERITY[x.action]).action
        return PolicyResult(strictest, tuple(new))
