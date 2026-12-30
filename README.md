# LoGuard Go SDK

Official Go application security telemetry SDK.

## Automatic security capture

```go
handler := monitor.Middleware(loguard.MiddlewareOptions{
    SecurityCapture: true,
    MaxBodyBytes: 32768,
    MaxJSONDepth: 8,
})(applicationHandler)
```

Capture is opt-in. It selects every response status as `http_request`; 401
remains `login_failed`. Existing registrations retain `http_error` and
status-based selection. `TrackAll` selects all statuses without enabling field
capture. A non-nil empty `TrackStatuses` map disables status-based selection.

The middleware observes only body bytes read by the application, never
pre-reading or draining a stream. Partial/unread bodies produce
`body_unavailable`. JSON objects/arrays, `application/*+json` and URL-encoded
forms are supported, including form-labeled JSON. Multipart/files are omitted.
Response bodies are not captured. Handler panics propagate and produce no event
in this integration. Response writer interfaces are preserved using
`github.com/felixge/httpsnoop`, including Flush/Hijack and implicit status writes.

Defaults: 32 KiB raw body/query, depth 8, 64 inspected fields and 4096 UTF-8 bytes
per field/key. Zero options select defaults. Body limits must be 1..1048576
bytes, depth 1..32; invalid limits panic at middleware construction. JSON object
keys are sorted before enforcing the field budget. Form bracket keys remain
literal; duplicate query/form names use the last inspected value.

Secret-like names are stripped recursively before queue admission. Empty results
are omitted; omission reasons use `body_*` / `query_too_large` metadata. Headers
are explicitly allowlisted, limited to 64 names and 512 UTF-8 bytes per value;
credential headers are always blocked. Filtering names is not PII detection and
does not inspect allowed values for embedded secrets. Review your data policy.
Trusted IP/CIDR proxy chains walk right to left until the first untrusted hop;
invalid/oversized chains fall back to the direct peer.

## Delivery and lifecycle

HTTP delivery uses one lazy worker per monitor, a 2000-event waiting queue and
batches up to 50. Overflow drops the newest event. Request cancellation does not
cancel delivery. Exhausted retries/process exit can lose events; no durable
spool is added. Direct Event/EventBatch behavior is unchanged.

Stop accepting HTTP requests, then call `monitor.Close(ctx)` with a deadline.
It stops HTTP event admission and waits for queued delivery attempts. Deadline
expiry does not cancel the worker's remaining attempts. Queue drain does not
guarantee ingest acceptance.

## Verification

```bash
go test -short -race ./...
go vet ./...
```


### Shared HTTP capture acceptance

`contracts/http-capture-v1.json` defines 39 shared body-policy cases, executed
by this SDK's regression suite. They cover nested secret fields, encoded form
names, duplicates, media-type normalization, malformed JSON, empty bodies,
UTF-8 truncation, field budgets and depth/size boundaries. Native tests cover
framework stream handling and delivery separately. Passing these vectors does
not establish staging delivery or identical behavior for every possible input.
Filtering field names does not identify all personal or sensitive values.

## Session context (entity analytics)

The HTTP integration attaches `meta.ctx = "s=<hash>; a=<hash>"`: keyed HMAC-SHA256 hashes of the server-side session id and the user id (key derived from your API key, or `LOGUARD_CONTEXT_KEY`). Raw session ids and user ids are never sent in `ctx`. This lets LoGuard detect session hijacking (one session from many networks), account switching inside one session and session floods. The session id is taken from the framework session or a standard session cookie; pass your own resolver if you use a custom cookie. The hash is identical across all LoGuard SDKs.
