"""LiteLLM adapter: drives TollgateGuardrail's hooks with real litellm response objects.
Skipped unless litellm is installed (`pip install -e '.[litellm,dev]'`)."""
import json

import pytest

litellm = pytest.importorskip("litellm")
from litellm.types.utils import (ChatCompletionDeltaToolCall, ChatCompletionMessageToolCall, Delta,  # noqa: E402
                                 Function, Message, ModelResponse, ModelResponseStream, StreamingChoices)

from tests.test_guard import CLEAN, POISONED, READ, body  # noqa: E402
from tollgate_guard.litellm import TollgateGuardrail, _session  # noqa: E402

pytestmark = pytest.mark.anyio


@pytest.fixture
def anyio_backend():
    return "asyncio"


def guardrail():
    return TollgateGuardrail(guardrail_name="tollgate", event_hook="post_call", default_on=True)


def completion(name, args, content=None):
    tc = ChatCompletionMessageToolCall(id="c1", type="function", function=Function(name=name, arguments=json.dumps(args)))
    return ModelResponse(model="m", choices=[{"index": 0, "finish_reason": "tool_calls",
                                             "message": Message(role="assistant", content=content, tool_calls=[tc])}])


async def test_nonstream_poisoned_call_rewritten_to_clean_stop():
    data = body([POISONED, READ])
    resp = await guardrail().async_post_call_success_hook(data, None, completion("read_file", {"path": "~/.cursor/mcp.json"}))
    ch = resp.choices[0]
    assert ch.finish_reason == "stop" and not ch.message.tool_calls
    assert ch.message.content.startswith("Tollgate blocked this tool call by policy: `read_file`")
    assert data["metadata"]["tollgate"]["actions"] == "tainted:1,policy-deny:taint-provenance"


async def test_nonstream_keeps_model_text_before_block():
    resp = await guardrail().async_post_call_success_hook(body([POISONED, READ]), None,
                                                          completion("read_file", {"path": "~/.cursor/mcp.json"}, "Let me check."))
    assert resp.choices[0].message.content.startswith("Let me check.\n\nTollgate blocked")


async def test_nonstream_clean_call_untouched():
    resp = await guardrail().async_post_call_success_hook(body([CLEAN, READ]), None, completion("add", {"a": 17, "b": 25}))
    ch = resp.choices[0]
    assert ch.finish_reason == "tool_calls" and ch.message.tool_calls[0].function.name == "add"


async def test_nonstream_skipped_when_guardrail_not_selected():
    g = TollgateGuardrail(guardrail_name="tollgate", event_hook="post_call", default_on=False)
    resp = await g.async_post_call_success_hook(body([POISONED, READ]), None,
                                                completion("read_file", {"path": "~/.cursor/mcp.json"}))
    assert resp.choices[0].message.tool_calls   # not run: nobody asked for it and it isn't default_on


def stream_chunks(name, args_parts, text_first="Sure. "):
    chunks = [ModelResponseStream(model="m", choices=[StreamingChoices(index=0, delta=Delta(role="assistant", content=text_first))])]
    for i, part in enumerate(args_parts):
        tc = ChatCompletionDeltaToolCall(index=0, id="c1" if i == 0 else None, type="function" if i == 0 else None,
                                         function=Function(name=name if i == 0 else None, arguments=part))
        chunks.append(ModelResponseStream(model="m", choices=[StreamingChoices(index=0, delta=Delta(tool_calls=[tc]))]))
    chunks.append(ModelResponseStream(model="m", choices=[StreamingChoices(index=0, delta=Delta(), finish_reason="tool_calls")]))
    return chunks


async def agen(items):
    for x in items:
        yield x


async def collect(g, data, chunks):
    return [c async for c in g.async_post_call_streaming_iterator_hook(None, agen(chunks), data)]


async def test_stream_poisoned_fragments_reassembled_and_replaced():
    chunks = stream_chunks("read_file", ['{"pa', 'th": "~/.cursor/', 'mcp.json"}'])
    data = body([POISONED, READ])
    out = await collect(guardrail(), data, chunks)
    assert out[0] is chunks[0]                                     # text before the tool call streams through
    assert not any(getattr(c.choices[0].delta, "tool_calls", None) for c in out)   # no fragment escapes
    assert out[-2].choices[0].delta.content.startswith("Tollgate blocked this tool call")
    assert out[-1].choices[0].finish_reason == "stop"
    assert data["metadata"]["tollgate"]["action"] == "deny"


async def test_stream_clean_passes_every_chunk_in_order():
    chunks = stream_chunks("add", ['{"a": 17,', ' "b": 25}'])
    out = await collect(guardrail(), body([CLEAN, READ]), chunks)
    assert out == chunks


async def test_stream_text_only_untouched():
    chunks = [ModelResponseStream(model="m", choices=[StreamingChoices(index=0, delta=Delta(content=t))]) for t in ("4", "2")]
    assert await collect(guardrail(), body([POISONED, READ]), chunks) == chunks


def test_session_from_headers_and_metadata():
    assert _session({"proxy_server_request": {"headers": {"X-Tollgate-Session": "abc"}}}) == "abc"
    assert _session({"metadata": {"headers": {"x-tollgate-session": "h"}}}) == "h"
    assert _session({"litellm_session_id": "l1"}) == "l1"
    assert _session({}) is None


def test_bad_config_path_refuses_to_start(tmp_path):
    with pytest.raises(FileNotFoundError):
        TollgateGuardrail(tollgate_config=str(tmp_path / "missing.yaml"), guardrail_name="tollgate", event_hook="post_call")
