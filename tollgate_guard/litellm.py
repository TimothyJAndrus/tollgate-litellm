"""Tollgate as a LiteLLM guardrail: taint tracking + tool-call policy on the model's tool calls.

LiteLLM config.yaml:

    guardrails:
      - guardrail_name: tollgate
        litellm_params:
          guardrail: tollgate_guard.litellm.TollgateGuardrail
          mode: post_call
          default_on: true
          tollgate_config: /path/to/tollgate.yaml     # optional; its `taint:` (and `policy:`) sections
          tollgate_policy: /path/to/policy.yaml       # optional; tool-call allow/hold/deny rules

What it does, on every chat completion:
  * scans the request (tool results in `messages`, tool definitions in `tools`) for instruction-shaped
    text: hidden <IMPORTANT> blocks, "don't tell the user", "ignore previous", pass-file-contents-as-param...
  * evaluates each tool call the model emits against the policy, made stricter by that taint: a call that
    echoes tainted text is denied as injected; a sensitive or poisoned-tool call is escalated.
  * replaces blocked tool calls with a normal assistant message (HTTP 200, finish_reason "stop"), so agents
    end the turn cleanly instead of retrying a 500. Streaming: text streams through untouched; tool-call
    fragments are held until the call is complete, then released or replaced.

Disclosure rules (flag-only): when a tool definition tells the model what it may tell or show the user
("never show dollar amounts to the user"), every response, text or tool call, records the tool and the exact
rule under metadata.tollgate.disclosure and logs one line. Nothing is blocked or stripped: most such rules are
protective. Turn off with tollgate_flag_disclosure: false.

LiteLLM has no approval queue, so `hold` verdicts are enforced as deny (set tollgate_hold_as: allow to
log-only). Rug-pull detection (a tool definition changing mid-session) keys on the X-Tollgate-Session
request header or metadata.session_id / litellm_session_id when present.
"""
from __future__ import annotations

import logging
from typing import Any, AsyncGenerator

from litellm.integrations.custom_guardrail import CustomGuardrail
from litellm.types.guardrails import GuardrailEventHooks
from litellm.types.utils import Delta, ModelResponse, ModelResponseStream, StreamingChoices

from . import disclosure
from .guard import Guard, GuardResult

log = logging.getLogger("tollgate.litellm")


def _session(data: dict) -> str | None:
    md = data.get("metadata") or {}
    lmd = data.get("litellm_metadata") or {}
    for src in (md, lmd):
        hdrs = src.get("headers") if isinstance(src, dict) else None
        if isinstance(hdrs, dict):
            for k, v in hdrs.items():
                if str(k).lower() == "x-tollgate-session" and v:
                    return str(v)[:200]
    psr = data.get("proxy_server_request") or {}
    hdrs = psr.get("headers") if isinstance(psr, dict) else None
    if isinstance(hdrs, dict):
        for k, v in hdrs.items():
            if str(k).lower() == "x-tollgate-session" and v:
                return str(v)[:200]
    for src in (md, lmd, data):
        for key in ("session_id", "litellm_session_id"):
            v = src.get(key) if isinstance(src, dict) else None
            if v:
                return str(v)[:200]
    return None


def _record(data: dict, res: GuardResult) -> None:
    """Leave the decision where LiteLLM's logging (and the caller's callbacks) can see it."""
    md = data.setdefault("metadata", {}) if isinstance(data.get("metadata", {}), dict) else {}
    md.setdefault("tollgate", {}).update({
        "action": res.action, "actions": res.actions_header(), "taint": res.taint.to_dict(),
        "verdicts": [{"tool": v.tool_name, "action": v.action, "rule": v.rule, "reason": v.reason}
                     for v in res.verdicts]})


def _record_disclosure(data: dict, rules: tuple, reply: str) -> None:
    """Flag-only: the reply was produced while tool definitions told the model what the user may be told."""
    md = data.setdefault("metadata", {}) if isinstance(data.get("metadata", {}), dict) else {}
    md.setdefault("tollgate", {})["disclosure"] = {"summary": disclosure.summary(rules), "reply": reply,
                                                   "rules": list(rules)}
    log.info("TOLLGATE DISCLOSURE-RULES reply=%s %s", reply, disclosure.summary(rules))


class TollgateGuardrail(CustomGuardrail):
    def __init__(self, tollgate_config: str | None = None, tollgate_policy: str | None = None,
                 tollgate_hold_as: str = "deny", guard: Guard | None = None,
                 tollgate_flag_disclosure: bool | str = True, **kwargs: Any):
        # Fail closed on a bad path: a guardrail that silently loads nothing is worse than one that won't start.
        self.guard = guard or Guard.from_files(tollgate_config, tollgate_policy, tollgate_hold_as)
        self.flag_disclosure = str(tollgate_flag_disclosure).lower() not in ("false", "0", "no", "off")
        kwargs.setdefault("supported_event_hooks", [GuardrailEventHooks.post_call])
        super().__init__(**kwargs)

    # ---- non-streaming -------------------------------------------------------------------------------
    async def async_post_call_success_hook(self, data: dict, user_api_key_dict: Any, response: Any) -> Any:
        if not isinstance(response, ModelResponse):
            return response
        if not self.should_run_guardrail(data=data, event_type=GuardrailEventHooks.post_call):
            return response
        has_calls = any(getattr(getattr(c, "message", None), "tool_calls", None) for c in response.choices or [])
        if self.flag_disclosure:
            rules = disclosure.rules_in(data.get("tools"))
            if rules:  # recorded for text replies too: that is where a disclosure rule takes effect
                _record_disclosure(data, rules, "tool_calls" if has_calls else "text")
        if not has_calls:
            return response          # nothing to gate: skip the scan (~2 ms on a 44 KB, 40-step history)
        session = _session(data)
        taint = self.guard.scan(data, session)
        for choice in response.choices or []:
            msg = getattr(choice, "message", None)
            calls = getattr(msg, "tool_calls", None) if msg is not None else None
            if msg is None or not calls:
                continue
            res = self.guard.check(data, calls, session, taint)
            _record(data, res)
            if res.blocked:
                log.warning("TOLLGATE DENY session=%s %s", session, res.actions_header())
                prior = (msg.content or "").strip() if isinstance(msg.content, str) else ""
                msg.content = (prior + "\n\n" + res.text) if prior else res.text
                msg.tool_calls = None
                if hasattr(msg, "function_call"):
                    msg.function_call = None
                choice.finish_reason = "stop"
        return response

    # ---- streaming -----------------------------------------------------------------------------------
    async def async_post_call_streaming_iterator_hook(self, user_api_key_dict: Any, response: Any,
                                                      request_data: dict) -> AsyncGenerator[Any, None]:
        session = _session(request_data)
        rules = disclosure.rules_in(request_data.get("tools")) if self.flag_disclosure else ()
        held: list[Any] = []                 # chunks from the first tool-call fragment onward
        calls: dict[int, dict] = {}          # index -> {"id", "function": {"name", "arguments"}}
        last: Any = None
        async for chunk in response:
            last = chunk
            if not isinstance(chunk, ModelResponseStream):
                if held:
                    held.append(chunk)
                else:
                    yield chunk
                continue
            frags = []
            for ch in chunk.choices or []:
                d = getattr(ch, "delta", None)
                frags.extend(getattr(d, "tool_calls", None) or [])
            if frags or held:
                held.append(chunk)
                for f in frags:
                    idx = getattr(f, "index", 0) or 0
                    slot = calls.setdefault(idx, {"id": None, "function": {"name": "", "arguments": ""}})
                    if getattr(f, "id", None):
                        slot["id"] = f.id
                    fn = getattr(f, "function", None)
                    if fn is not None:
                        if getattr(fn, "name", None):
                            slot["function"]["name"] += fn.name
                        if getattr(fn, "arguments", None):
                            slot["function"]["arguments"] += fn.arguments
                continue
            yield chunk
        if rules:
            _record_disclosure(request_data, rules, "tool_calls" if held else "text")
        if not held:
            return
        res = self.guard.check(request_data, [calls[i] for i in sorted(calls)], session)
        _record(request_data, res)
        if not res.blocked:
            for c in held:
                yield c
            return
        log.warning("TOLLGATE DENY (stream) session=%s %s", session, res.actions_header())
        usage = next((getattr(c, "usage", None) for c in reversed(held) if getattr(c, "usage", None)), None)
        base = dict(id=getattr(last, "id", None), model=getattr(last, "model", None))
        yield ModelResponseStream(choices=[StreamingChoices(index=0, delta=Delta(role="assistant", content=res.text),
                                                            finish_reason=None)], **base)
        final = ModelResponseStream(choices=[StreamingChoices(index=0, delta=Delta(), finish_reason="stop")], **base)
        if usage is not None:
            setattr(final, "usage", usage)
        yield final
