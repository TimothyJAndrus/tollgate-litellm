"""Tollgate guard: taint tracking + tool-call policy for LLM agent tool calls.

    from tollgate_guard import Guard
    res = Guard().check(request_body, tool_calls)    # -> GuardResult(action, verdicts, taint, text)

LiteLLM guardrail: tollgate_guard.litellm.TollgateGuardrail (needs `pip install tollgate-litellm[litellm]`).
"""
from .guard import Guard, GuardResult, block_text, normalize_tool_calls
from .policy import CallVerdict, Policy, PolicyResult
from .taint import Taint, TaintConfig, TaintTracker

__all__ = ["Guard", "GuardResult", "block_text", "normalize_tool_calls", "CallVerdict", "Policy", "PolicyResult",
           "Taint", "TaintConfig", "TaintTracker"]
__version__ = "0.1.0"
