# Diagnostics and observability

The endpoints that answer questions and change nothing — plus the few that do change something, kept apart on purpose. Every
path on this page is checked by a test against the router, so a renamed endpoint cannot leave this page lying.

## Start here: symptom to next step

The fastest path through this page, for the question you actually have:

| You are asking | Ask | Then |
|---|---|---|
| "Is anything broken right now?" | `GET /ready` | a warning names its feature; a 503 names `database` or `listeners` |
| "Why do tasks fail?" | `GET /api/stats/tasks/failures` | the reason table below turns a code into a cause |
| "Is this one problem or many?" | `GET /api/stats/failures/signatures` | one row per shape; the answer carries the rerun request |
| "Which build failed, and why?" | `GET /api/stats/builds/failures` | an environment problem or a code problem, grouped by cause |

## Preview: what would happen

| Endpoint | The question it answers |
|---|---|
| `POST /api/notification-routes/preview` | Would this notification reach anyone, and which route rejects it? |

It **executes nothing**. The call is audited, and costs no side effect beyond the audit row.

## Inspect: what is happening

| Endpoint | The question it answers |
|---|---|
| `GET /api/stats/tasks/failures` | Why do tasks fail, grouped by reason, type, agent or engagement? |
| `GET /api/stats/failures/signatures` | What **shape** of failure dominates — four 401s or one expired token? |
| `GET /api/exports/capabilities` | What does the download and diagnostics surface accept? |
| `GET /ready` | Is the process healthy — and are delivery, actions, retries, plugins? |

### What the failure reasons mean

`GET /api/stats/tasks/failures` groups by a `reason` code derived from the error text. The classification is **first-match on
substrings**, most specific first, and it is a starting point for investigation rather than a verdict — the raw error travels
beside it, and anything unmatched is collected as `other` with an example rather than dropped.

| Reason | Matched on | Usually means |
|---|---|---|
| `timeout` | timeout, timed out, deadline exceeded | the beacon did not answer in time — check the link before the command |
| `access_denied` | access denied, permission denied, privileges, 401/403 | the host refused: wrong privilege level, not a broken task |
| `defender` | defender, antivirus, AMSI, quarantine | an endpoint-protection product interfered |
| `not_found` | not found, no such file, does not exist | the path or binary is not there |
| `network` | connection refused/reset, unreachable, broken pipe | the connection failed in transit |
| `dns` | no such host, name resolution | resolution failed before any connection |
| `tls` | TLS, certificate, x509, SSL | a certificate or handshake problem |
| `unsupported` | unsupported, unimplemented, unknown command, invalid task type | the agent does not implement what was asked — often a version mismatch |
| `disk` | no space, disk full, read-only file system | the write could not land |
| `cancelled` | cancelled/canceled, aborted, killed | someone or something stopped it; not a failure of the task |

Two of these are worth reading twice: `cancelled` is not a fault, and `unsupported` usually means the **agent binary is older
than the console**, which no amount of retrying fixes.

### What a plugin rejection tells you to do

Plugin HTTP routes are retired from the teamserver router. Validate packages locally before shipping them:

| The reason mentions | Next step |
|---|---|
| `signature`, `digest` | the package was modified after signing — re-stamp it with `cmd/sign-plugin` and check `plugins.trusted_keys` |
| `manifest`, `yaml` | the manifest is invalid — run `go run ./cmd/plugin-check <dir>` and fix the error-level findings |
| `entry`, `interpreter` | the entry file or interpreter is missing — check `manifest.entry` and the interpreter tier |
| `untrusted`, `unknown signing key` | the signing key is not in plugins.trusted_keys — add the key, or re-sign with one that is |

Anything else gets **no invented advice**: a hint that guesses is worse than an empty one, because it sends the operator to the
wrong place with confidence.

## Two conventions every report follows

**Scope: `?engagement=<id>` or `?engagement=none`.** The failure report, the failure-shape view and the duration report all
take it, resolved through the tenant scope, so "what went wrong in **this** exercise" cannot silently answer a different
question. `none` is the inverse question an operator needs: hosts no deadline will ever stop. An unusable value is a **400**,
never a filter that quietly selects everything.

**Self-description: every export names what it contains.** A filtered file looks exactly like an unfiltered one, so:

| header | on | says |
|---|---|---|
| `X-Task-Export-Scope` | task CSV/JSON | the filters that shaped the rows, sorted, or `all` |
| `X-Task-Export-Truncated` | task CSV/JSON | whether the row cap cut the answer |
| `X-Audit-Export-Scope` | audit NDJSON | the same, for the chain export |
| `X-Audit-Export-Filtered` | audit NDJSON | whether the file is a selection (and therefore **not** a contiguous hash chain) |

`GET /api/exports/capabilities` publishes these names, so a client reads them from the API rather than from this page.

## Act: the endpoints with side effects

| Endpoint | What it does |
|---|---|
| `POST /api/notification-routes/{id}/test` | **Delivers a real message** to the configured target (disabled route: 409, 10 s cooldown) |
| `POST /tasks/rerun-by-signature` | **Re-dispatches** the failed tasks that share one shape (bounded to 100) |

`/api/exports/capabilities` marks the delivery test with `side_effects: true`, so a client offering "run all diagnostics" can
exclude it without guessing — and the test that enforces that requires **exactly** that set.

### Reruns are idempotent, and that is why a double click is safe

A rerun does not invent a new identity: it carries the original task's **idempotency key**, and an unkeyed original gets a
deterministic `rerun:<id>` key derived from its own id. So a button pressed twice re-submits the **same** key and the queue
returns the row it already created instead of stacking a duplicate — which matters most exactly where this endpoint is used,
on a bulk action over dozens of failures. The response reports those as `already queued` in `skipped`, with the reason stated,
so a `queued` count lower than `matched` is explained rather than mysterious.

The same protection is what makes the bound meaningful: `limit` (default and maximum 100) caps how much **new** work one call
can create, not how many times a client may ask.

## Clear: making a fixed problem stop looking broken

| Endpoint | What it clears |
|---|---|
| `POST /api/notification-routes/stats/reset` | Delivery counters for one route, or all |

Both are audited. An indicator that can only get worse is one operators learn to ignore.

## The exit-code contract for the offline verifiers

`cmd/verify-bundle`, `cmd/verify-audit` and `cmd/verify-plugin` share one contract — `0` matches, `1` wrong, `2` unreadable,
`3` intact-but-unproven, `4` intact-but-incomplete — documented in `docs/VERIFIERS.md` rather than repeated here.
