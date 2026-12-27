# audifact-runtime

A client-side proxy that requires an Audifact receipt before an MCP tool call runs.

The harness points its MCP server address at this process. This process writes a decision to Audifact, waits for an `event_hash`, and only then forwards `tools/call` to the real MCP server. When the tool returns or fails, it writes an outcome with `decision_event_hash`.

Setup messages, tool listings, and reads are forwarded as they are. Only `tools/call` is gated.

This package does not change the Audifact server. It talks to the server as a client, using [audifact-sdk](https://github.com/audifact/audifact-sdk) 0.5.0.

## Install

Python 3.10 or newer.

```bash
pip install "git+https://github.com/audifact/audifact-runtime.git@v0.1.0"
```

From a checkout:

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

## API key

The Audifact API key is read from the environment. It is not written to the ledger, and it is not forwarded to the tool server.

```bash
export AUDIFACT_API_KEY="paste-your-key-here"
```

Optional settings:

| Variable | Default | Meaning |
| --- | --- | --- |
| `AUDIFACT_BASE_URL` | `https://api.audifact.io` | Audifact API origin |
| `AUDIFACT_AGENT_NAME` | `audifact-runtime` | Agent name on each receipt |
| `AUDIFACT_TIMEOUT` | `10` | Seconds to wait for one decision or outcome receipt |
| `AUDIFACT_PRIVATE_KEY_PATH` | unset | Use your own Ed25519 seed instead of managed signing |
| `AUDIFACT_PENDING_PATH` | `~/.local/state/audifact-runtime/pending.sqlite` | Outcomes Audifact has not accepted yet |
| `AUDIFACT_LOCAL_PATH` | `~/.local/state/audifact-runtime/local.sqlite` | Local second record of gated calls |

`AUDIFACT_TIMEOUT` must be a number greater than zero.

## Point a harness at the proxy

### Local server (stdio)

The harness starts `audifact-runtime`. The runtime starts the real server.

```bash
audifact-runtime stdio -- python server.py
```

A typical MCP client config:

```json
{
  "mcpServers": {
    "tools": {
      "command": "audifact-runtime",
      "args": ["stdio", "--", "python", "server.py"],
      "env": {
        "AUDIFACT_API_KEY": "paste-your-key-here"
      }
    }
  }
}
```

Frames are newline-delimited JSON on stdin and stdout. One message is one line: a JSON object, or a JSON array for an older batch. A blank line is skipped. A line that is not JSON, or that is not an object or an array, is logged without the line and is not treated as a message. The tool server's own stderr is left attached to this process. While a `tools/call` is waiting, a harness request, response, or notification is passed to the tool server, and the tool server's reply to that request is passed back. A harness batch is passed through when none of its items is `tools/call`, as one JSON array on one line. A batch that contains a `tools/call` waits, and each `tools/call` in it is gated after the current call returns. Another `tools/call` waits and is gated after the current call returns. A question the server asks in the middle of that call can be answered before the tool reply. A `tools/call` with no id is not sent to the tool server, is not recorded, and gets no reply.

### Remote server (streamable HTTP)

```bash
audifact-runtime http --listen 127.0.0.1:8765 --upstream http://127.0.0.1:3000/mcp
```

Point the harness at `http://127.0.0.1:8765/mcp`.

The listen path is not appended. Every request is forwarded to the `--upstream` URL. `POST` bodies that are not JSON are refused, so a call cannot skip the gate by sending a body this process cannot read. `GET` and `DELETE` are forwarded.

Headers from the harness, including a tool-server `X-API-Key` or `Mcp-Session-Id`, are forwarded to the upstream server. The Audifact API key stays on the Audifact request only.

A gated `tools/call` whose upstream body is one JSON-RPC object is returned as JSON. A server-sent event stream that contains only that object is returned as JSON too. Data lines of one server-sent event are joined with newlines and read when the event ends. A JSON array is read one object at a time. An array item that is not an object is logged and ignored. An event that cannot be read, or that is not an object or a list, is logged and skipped. The log does not include the event body. When the stream also contains a server request or a notification before the tool reply, each of those events is forwarded to the harness as it arrives, as chunked server-sent events. The harness answer is passed back to the tool server while the call is still waiting. Once the tool reply whose id matches the call has arrived, the runtime stops reading that stream, records the outcome, and does not wait for the upstream stream to close. When a batch is returned as server-sent events, the other replies in that batch are sent on the same stream. A batch answered as JSON is still one JSON array. A message in the batch that is not `tools/call` uses the stream object whose id matches it and which has no method. A later notification on that stream is forwarded and is not used as that reply. A notification adds no reply of its own. If that message has an id and no matching reply arrives, the read fails. The failure is logged as `audifact-runtime: an SSE reply was not read.` The log does not include the event body. A single message that is not a batch still fails the request, and that failure is logged the same way. In a batch, that item becomes an error reply with that item's id. The tool reply and the other replies stay. The tool outcome does not change because another item failed. A `tools/call` with no id is ignored. It is not sent to the tool server, it is not recorded, and it gets no reply. The log does not include the message. A plain JSON body is still that JSON value. Other requests are returned with the upstream status and body.

## What is stored

Arguments and results are not sent to Audifact. Each receipt stores a short label (the tool name, at most 80 characters) and a SHA-256.

The decision hash is `tool_call_sha256`. It uses the same byte rules as the code-execution `result_sha256`: UTF-8 of `json.dumps(value, sort_keys=True, separators=(",", ":"))`, no trailing newline.

The hashed value is `{"arguments": <arguments>, "tool": <tool name>}`.

Worked example. Tool `weather`, arguments `{"city": "Paris"}`:

```text
{"arguments":{"city":"Paris"},"tool":"weather"}
tool_call_sha256 = 653758100348c2e289eed243cb27cd8baf93a63c10d4e5334f560b282681c1b8
```

The outcome hash is `result_sha256` of the JSON value the tool returned. For the proxy, that value is the upstream JSON-RPC response.

```text
{"ok":true,"temp_c":18}
result_sha256 = b6306ee17809f52ccf6e879756d7156e01a0279b4715d0dfaafa96fa197503fe
```

Decision fields:

- `decision_type`: `tool_call`
- `decision_label` and `decision_value`: the short tool name
- `context_json.tool_call_sha256`
- `context_json.tool_name`: the same short label

Outcome fields:

- `outcome_type`: `tool_result`
- `outcome_value`: `1.0` when the call returned, `0.0` when it failed
- `outcome_label`: `ok` or `failed`
- `decision_event_hash`: the decision this outcome belongs to
- `output_json.result_sha256`
- `output_json.status`: `ok` or `error`
- `output_json.tool_name`

These fields go in the private `context_json` and `output_json`. The runtime does not set `public_context_json` or `public_output_json`.

A failed tool still gets an outcome. If the tool raises, the hash covers only `{"error_type": "<exception class>"}`. The exception message is not stored and is not returned to the harness. The harness sees `The tool failed.` An MCP result with `isError: true`, or a JSON-RPC `error`, is a failure outcome too, and the harness still receives the upstream response.

If the tool returns a value that is not JSON, the outcome is a failure and the hash covers `{"error_type": "result_not_json"}`.

## When the tool does not run

The tool runs only if Audifact returns a 64-character hex `event_hash` before the timeout.

If Audifact times out, returns an error, or rejects the decision, the tool is not called. The caller gets a short error that says why. Rejection text includes a status code, not the response body.

If the receipt arrives after the timeout, the tool still does not run. A decision can exist for a call that did not run, and that decision may have no outcome.

If the outcome write fails after the tool has already run, the runtime tries that write once. It does not pause, and it does not retry, before it returns. The caller receives the tool response right away. The runtime does not turn that response into an error, and it does not send a later message to the harness.

The missed outcome is saved in a local SQLite database, one row per decision. The default path is `~/.local/state/audifact-runtime/pending.sqlite`. `AUDIFACT_PENDING_PATH` sets a different file path. The directory is owner-only (mode 0700). The database file is owner read and write only (mode 0600), and so are SQLite's `-wal`, `-shm`, and `-journal` files when they exist. Those modes are set on the directory and the files. The process umask is left as it is. The runtime does not change the mode of a shared directory such as `/tmp` or the home directory itself. Each row stores the decision `event_hash`, the result hash, and whether the tool succeeded. It also stores the tool name, the UTC time, and the MCP request id, as labels. It does not store arguments or the result body. The runtime log says the outcome is pending. A second miss for the same decision does not replace the first row. A `pending.json` file from an older version is left in place and is not read.

A background thread sends due outcomes when the process starts, and again every 30 seconds while it runs. Before each gated tool call, that thread is paused so an older pending outcome is not sent in front of the new call. Overlapping gated calls keep it paused until the last one finishes. A send that has already reached Audifact is not waited on. The later outcome uses the saved decision `event_hash` as `decision_event_hash`. The tool is not run again. A row is removed when Audifact accepts the outcome. A row is also removed when Audifact answers `OUTCOME_ALREADY_RECORDED`, because that outcome is already on the ledger for the same decision. Any other refusal, or an Audifact that cannot be reached, leaves the row saved. The next try for that row waits 30 seconds after the first miss, then twice as long after each later refusal, up to one hour. The request id and the time stay in the database until the row is removed. They are not fields on the outcome event. The harness is not asked to remember the pair. The pair is the decision and the later outcome on Audifact.

The timeout covers the wait for Audifact. The wait for the tool server itself has no limit. In client-key mode, a gated call and a background flush each send with the timeout for that request. One does not change the timeout on the client the other is using.

## Signing

Managed signing is the default. The client sends the API key and the agent name. Audifact holds the agent key and signs the decision and the outcome. The runtime never sees that private key.

To sign on this machine instead, set `AUDIFACT_PRIVATE_KEY_PATH` to a file that contains one line: the base64 Ed25519 seed from `AudifactClient.generate_keypair()["private_key"]` (32 bytes). The runtime signs each decision and each outcome with that key and registers the matching public key on the agent. The private key is not written to the ledger, to logs, or to this repo.

```bash
python -c 'from audifact import AudifactClient; from pathlib import Path; Path("agent.key").write_text(AudifactClient.generate_keypair()["private_key"] + "\n")'
export AUDIFACT_PRIVATE_KEY_PATH="$PWD/agent.key"
```

Keep that file readable only by the user who runs the proxy. `*.key` is listed in `.gitignore`.

Agent registration uses the SDK `POST /agents` call, which sends the public key with the API key. The signed requests are the decision and the outcome.

Use the same signing mode for a decision and its outcome. Managed and client-signed events are different keys. This process uses one mode for both, chosen at startup.

## Local second record

Each gated `tools/call` that receives a decision receipt is also saved in `~/.local/state/audifact-runtime/local.sqlite`. `AUDIFACT_LOCAL_PATH` sets a different file path. This file is separate from `pending.sqlite`. Pending rows are removed after Audifact accepts the outcome. The local row stays.

A directory the runtime creates is owner-only (mode 0700). A directory that already exists is left as it is, including a shared directory such as `/tmp` or the home directory. The database file is owner read and write only (mode 0600), and so are SQLite's `-wal`, `-shm`, and `-journal` files when they exist.

A row stores the decision event hash, the outcome event hash when there is one, whether that outcome is still pending, the agent name, the tool name, the canonical bytes that were hashed, `tool_call_sha256`, and `result_sha256`. Decision bytes are the canonical JSON of the arguments and the tool name. Outcome bytes are the canonical JSON of the tool server's JSON-RPC response, or `{"error_type": "..."}` when the tool raised or the result was not JSON. None of that content is sent to Audifact. A new decision row stays pending until those outcome bytes are saved. If that save fails, or the process stops before it, the row stays pending.

If the local save fails, the tool still runs. The runtime waits for a lock on this file and retries the write before giving up. The log says `audifact-runtime: the local record is missing.` The gating rule does not change.

```bash
audifact-runtime compare
```

Compare reads that file. It does not start the proxy, and it does not send pending outcomes. For each row it recomputes both hashes from the saved bytes and checks them against the hashes stored in that row. It then asks Audifact, once for each local decision hash and once for each local outcome hash, whether the hash computed from those bytes matches the ledger. That request is the org API key, the agent public key, the event hash, the field (`tool_call_sha256` or `result_sha256`), and that hash. The server answers true or false and does not return the stored field. A true means the local hash matches the ledger. A false means it does not match, or the event is not there for this agent.

For each local row that has outcome bytes and an outcome event hash, compare also asks whether the ledger records that outcome with this row's decision. That request is the org API key, the agent public key, the outcome event hash, and the decision event hash. It does not send a field name, and it does not send the local contents. The server answers true or false and does not return the stored decision. A false means the ledger records that outcome with a different decision, or the outcome is not there for this agent.

Compare prints a line when local content no longer matches its stored hash, when an outcome is missing from the local record, when an outcome is still waiting to be sent, when an outcome is saved with a different decision, when the ledger records an outcome with a different decision, when a local row could not be read, when the ledger answers false, or when a check does not answer. It names a row it could not read and does not skip it. It exits nonzero if any of those is true, and if the local file is not there. It does not upload the local contents. It does not list this agent's other ledger events.

## Limit

Whoever controls the machine can bypass this proxy. They can point the harness at the real server, or change the process so it calls the tool without waiting. This version keeps a second record of each gated call in the local file above. `audifact-runtime compare` checks that record against itself and against the ledger. A bypass that left no local row is visible only when that event hash is already known from somewhere else.

Audifact stores the digest, not the arguments or the result. The local file stores the canonical bytes that were hashed. Those bytes stay on this machine.

This version does not gate tools a harness runs itself, and it does not ship framework adapters or a TypeScript client. A server request in the middle of a `tools/call` is relayed to the harness, and the harness answer is passed back to the tool server while that call waits. That server request is not recorded as a tool result. A harness request during that call is passed to the tool server, and the tool server's reply is passed back. A harness batch with no `tools/call` is passed through as one JSON line. A batch that contains a `tools/call` stays queued until the current call returns. Another `tools/call` stays queued until the current call returns.

## Tests

```bash
pytest
```

Tests use a fake Audifact and a fake tool server. They do not call a live Audifact API.

## License

MIT. See LICENSE.
