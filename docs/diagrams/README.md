# Diagrams

Five diagrams, drawn from the code. Each `.html` file is self-contained and is the source of
truth: open it in a browser. GitHub shows the markup of an HTML file, not the drawing, so every
diagram has a `.png` beside it, exported from the HTML.

## Architecture

![Architecture: an AI agent calls a LiteLLM proxy that runs TollgateGuardrail after the upstream model answers; tollgate-scan runs the same detectors offline against an MCP server's tool list and a lock file](architecture.png)

[`architecture.html`](architecture.html): the two ways into this package. At runtime, `TollgateGuardrail` runs inside a LiteLLM proxy in `post_call` mode, loads its policy and config files at start, and leaves each decision in the request metadata for LiteLLM's logging callbacks. Offline, `tollgate-scan` (the command, or the GitHub Action that wraps it) asks an MCP server for its tool list and pins or checks the definitions against a lock file.

## Inside the package

![Architecture detail: litellm.py calls guard.py and disclosure.py, guard.py uses policy.py and taint.py, and scan.py uses labels.py, pin.py and the same taint.py](architecture-tollgate-guard.png)

[`architecture-tollgate-guard.html`](architecture-tollgate-guard.html): the eight modules of `tollgate_guard` and which entry path uses which. `taint.py` holds the detectors that both the guardrail and the scanner run.

## A blocked tool call

![Sequence: request, model response with tool calls, post-call hook, Guard.scan, Guard.check, tool calls replaced by an assistant message, 200 to the agent](sequence-tool-call.png)

[`sequence-tool-call.html`](sequence-tool-call.html): the non-streaming path in `async_post_call_success_hook` when the verdict is deny. The agent gets a normal `200` whose `finish_reason` is `stop`.

## Streaming

![Sequence: text chunks are yielded at once, chunks from the first tool-call fragment are held, then replaced when blocked or released in order](sequence-streaming.png)

[`sequence-streaming.html`](sequence-streaming.html): what `async_post_call_streaming_iterator_hook` yields, holds, releases and replaces, so that no fragment of a blocked call reaches the agent.

## Checking a pin

![Sequence: tollgate-scan --check loads the lock, asks the MCP server for its tools, diffs them against the pinned fingerprints, scans only what changed and exits 3](sequence-pin-check.png)

[`sequence-pin-check.html`](sequence-pin-check.html): `tollgate-scan --check` against one pinned MCP server whose definitions changed.

## Left out, on purpose

- When the verdict is allow, the non-streaming hook returns the response unchanged. A response
  with no tool calls skips the scan entirely. Neither is drawn.
- Disclosure rules (`disclosure.py`) are flag-only and appear as a module, not as a flow.
- The scanner's other sources: a JSON file, stdin and the Smithery registry (`--smithery`).
  The diagrams show the remote MCP server only.
- `--pin` itself. It is the same fetch followed by writing the lock.
- In the check sequence: exit `0` when nothing changed, exit `2` when the lock cannot be read,
  and a server that does not answer (reported as `UNREACHABLE`, which also exits `3`).
- In the package detail: `taint.py` importing the verdict types from `policy.py`, and `pin.py`
  importing `normalize` from `scan.py`.
- `evals/`, the tests and the CI and publish workflows.
- No state machine: a verdict (`allow`, `hold`, `deny`) is a result, not a lifecycle. No
  deployment diagram: this is a library, a command and a GitHub Action, and it runs wherever
  LiteLLM or the CI job runs. No data-model diagram: the only persisted shape is the lock file
  (sources, each with its kind and its tools, each tool with a fingerprint and the full
  definition), and that sentence covers it.

## Keeping them current

`manifest.yaml` lists each diagram, the source files it depicts, and the commit at which it was
last checked against them (`verified_commit`).

**A major change updates the affected diagram in the same pull request.** Major means: a
component, external dependency or trust boundary added or removed; a changed call or message; a
renamed hook, command, flag, module or endpoint that a diagram names. Refactors, tests, copy,
new detector patterns and dependency bumps are not major.

Check for drift with the `diagram_drift.py` script from the `project-diagrams` skill:

```bash
python3 diagram_drift.py .                                     # OK, or which diagrams are stale and why
python3 diagram_drift.py . --mark-verified sequence-streaming  # after checking or redrawing one
```

`STALE` means a listed source changed since `verified_commit`. Read the change. If the diagram
is still right, mark it verified; if not, redraw it from the code, re-run the checks of the
`diagram-design` skill (`self_check.py`, `verify_geometry.py`, then render and look), and mark it.

After changing an `.html` file, export its image again at scale 2 in the same commit, from the
`diagram-design` skill directory:

```bash
python scripts/export_png.py docs/diagrams/architecture.html docs/diagrams/architecture.png 2
```

The diagrams use the AITeCXO profile, selected by the `.diagram-design` file at the repository
root. Nothing in them names a real account, server, address or person.
