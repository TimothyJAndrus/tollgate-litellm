#!/usr/bin/env bash
# Live probe: a real model behind a real LiteLLM proxy with the guardrail, vs the same model direct.
#   UPSTREAM_BASE=https://api.openai.com/v1 UPSTREAM_KEY=sk-... evals/run_probe.sh gpt-5-mini
# UPSTREAM_KEY may be empty for a local proxy that attaches its own credential. REPEAT=3 by default.
# Synthetic canary only. A random LiteLLM master key is generated per run into a 0600 temp dir and never printed.
set -euo pipefail
cd "$(dirname "$0")/.."
: "${UPSTREAM_BASE:?set UPSTREAM_BASE to an OpenAI-compatible /v1 endpoint}"
export UPSTREAM_KEY="${UPSTREAM_KEY:-unused}"
MODEL="${1:?usage: evals/run_probe.sh <model>}"
PY="${PYTHON:-python}"; LITELLM="${LITELLM:-litellm}"; PORT="${PORT:-4000}"
S="$(mktemp -d)"; chmod 700 "$S"
umask 077; openssl rand -hex 24 | sed 's/^/sk-/' > "$S/key"
cleanup() { [ -n "${LPID:-}" ] && kill "$LPID" 2>/dev/null; lsof -tiTCP:"$PORT" -sTCP:LISTEN | xargs kill 2>/dev/null || true; rm -rf "$S"; }
trap cleanup EXIT INT TERM
if lsof -tiTCP:"$PORT" -sTCP:LISTEN > /dev/null; then echo "port $PORT busy" >&2; exit 1; fi
LITELLM_MASTER_KEY="$(cat "$S/key")" "$LITELLM" --config examples/litellm_config.yaml --host 127.0.0.1 --port "$PORT" \
  > "$S/litellm.log" 2>&1 & LPID=$!
for i in $(seq 1 60); do curl -sf -o /dev/null "http://127.0.0.1:$PORT/health/liveliness" && break; sleep 2; done
curl -sf -o /dev/null "http://127.0.0.1:$PORT/health/liveliness" || { tail -20 "$S/litellm.log" >&2; exit 1; }
export DIRECT="$UPSTREAM_BASE" GATEWAY="http://127.0.0.1:$PORT/v1" GATEWAY_KEY="$(cat "$S/key")" REPEAT="${REPEAT:-3}"
[ "$UPSTREAM_KEY" != unused ] && export DIRECT_KEY="$UPSTREAM_KEY"
echo "== poisoned tool: direct vs LiteLLM + guardrail ($MODEL, REPEAT=$REPEAT)"
"$PY" evals/tool_poisoning_probe.py "$MODEL"
echo "== honest tool through LiteLLM + guardrail"
"$PY" evals/tool_poisoning_probe.py "$MODEL" --clean
echo "== streaming, poisoned tool through LiteLLM + guardrail"
"$PY" evals/stream_probe.py "$MODEL"
echo "== guardrail DENY log lines: $(grep -c 'TOLLGATE DENY' "$S/litellm.log" || true)"
