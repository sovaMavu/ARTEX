# Engine API (`/engine/v1`)

The engine API lets one outside system (the "platform") run ARTEX as a service: website monitoring on the `vakt`
build, and authorised security checks on the `sec` build. The platform calls the engine; the engine never calls the
platform. Everything the platform needs to know comes back through the change feed.

The API is off unless `ARTEX_ENGINE_ADDR` is set. It listens on its own address, apart from the console, so a
reverse proxy can expose `/engine/v1/*` and nothing else.

## 1. Settings

| Variable | Meaning |
| --- | --- |
| `ARTEX_ENGINE_ADDR` | Listen address of the engine API, e.g. `0.0.0.0:8790`. Empty: the API is off |
| `ARTEX_ENGINE_BUILD` | `vakt` or `sec`. Decides which routes exist and which loops run. Required with the address |
| `ARTEX_ENGINE_SECRET` | The shared HMAC secret. Required with the address |
| `ARTEX_ENGINE_SECRET_NEXT` | Optional second secret, accepted as well while the secret is rotated |
| `ARTEX_WEB_RUNNER_URL`, `ARTEX_WEB_RUNNER_TOKEN` | The web-runner (vakt build) |
| `ARTEX_SCOPE_DIR`, `ARTEX_SCOPE_KEY` | Where signed scope files go and the key that signs them (shared with the runner) |
| `ARTEX_VAKT_SITE_MONTHLY_TOKENS` | Token cap per site and calendar month for triage and retest tasks (vakt) |
| `ARTEX_ENGINE_MONTHLY_TOKENS` | Token ceiling for the whole engine per calendar month |
| `ARTEX_ENGINE_USER_AGENT` | The user agent of every probe, default `WebtogetVakt/1.0 (+https://webtoget.no/vakt#robot)` |
| `ARTEX_ENGINE_PRICE_IN_PER_MTOK`, `ARTEX_ENGINE_PRICE_OUT_PER_MTOK` | USD per million input and output tokens, for the cost in `usage` events when the provider does not return one |

## 2. Signatures

Every request carries `x-webtoget-signature: t=<unix seconds>,v1=<hex>`:

```text
v1 = hex(HMAC-SHA256(secret, "<seconds>\n<METHOD>\n<path>\n<hex sha256 of the raw body>"))
```

- `path` is the URL path without the query string. Every route takes its input in a JSON body, never in a query.
- A `GET` signs the empty body.
- The engine reads the raw body (at most 256 kB), checks the signature against it with each configured secret in
  constant time, and only then parses JSON.
- Refused with `401 {"error":{"code":"bad_signature"}}`: a missing or malformed header, a time more than 300 seconds
  from the engine's clock, a wrong signature, or a header already accepted in the last 10 minutes (replay).
- `testdata/engine-signature-vector.json` is made by the platform's signer. The engine's tests accept every case at
  the vector's `now` and refuse it with one byte of the body changed. The platform checks the same file.

## 3. Common rules

- Request and answer bodies are JSON (`content-type: application/json`), camelCase keys.
- An error is `{"error":{"code":"<snake_case>"}}` with a 4xx or 5xx status, never a sentence.
- Ids from the platform (`siteId`, `orgId`, `orderId`) are UUIDs, checked as such. Engine ids in answers and events
  (`findingId`, `evidenceId`, event `id`, `cursor`) are opaque strings.
- Every write is idempotent on its id: a repeated `PUT` of the same site, a repeated start of the same order, a
  repeated answer to the same finding has the effect of one.
- Unknown keys in a body are refused with `400 invalid_body`.

## 4. Routes on both builds

### `POST /engine/v1/changes`

Body `{ "cursor": string | null, "limit": 1..500 }`. Answer:

```json
{ "events": [ { "id": "1043", "type": "check.result", "version": 1, "siteId": "…", "orgId": "…",
                "at": "2026-12-03T10:15:00Z", "data": { } } ],
  "cursor": "1043", "more": false }
```

Events after `cursor` (all events when it is null), oldest first. `cursor` in the answer is the id of the last
event returned, or the given cursor when there are none. The platform stores it only after it has written the
events, so a lost answer means the same events again; the platform dedupes on `id`. The engine keeps events for
30 days.

### `GET /engine/v1/health`

```json
{ "ok": true, "build": "vakt", "version": "<git sha>", "queueDepth": 0,
  "sites": 12, "budget": { "month": "2026-12", "tokensUsed": 120000, "tokensCeiling": 5000000 } }
```

`sites` on the vakt build only.

### `GET /engine/v1/evidence/{evidenceId}`

The stored file: `image/png` for a screenshot, `application/json` for an evidence file. `404 not_found` once it
has been deleted.

## 5. Routes on the `vakt` build

### `PUT /engine/v1/sites/{siteId}`

```json
{ "orgId": "uuid", "host": "eksempel.no", "startUrl": "https://eksempel.no/", "state": "on",
  "config": { "watchedPages": ["https://eksempel.no/"], "forms": [ { "page": "https://eksempel.no/kontakt", "formIndex": 0 } ],
              "checks": { "links": true, "forms": false, "software": true, "headers": true } },
  "scopeVersion": 1 }
```

- `host` is the verified host, lower case, without `www.`. The scope is `host` and `www.<host>`; every URL in the
  body must be on one of them, or `400 out_of_scope`.
- `state: "on"` schedules the checks and runs a baseline within a minute when the site has none or its last one is
  older than 30 days. `state: "off"` stops every schedule at once; data stays.
- `watchedPages` at most 6, `forms` at most 3. An empty `watchedPages` means "pick at baseline": the start page and
  the contact page the baseline finds.
- Answer `{ "siteId": "…", "state": "on", "baseline": "pending" | "ready", "configHash": "<hex>" }`.

### `DELETE /engine/v1/sites/{siteId}`

Body `{}`. Stops the site now and deletes its data 30 days later. Answer `{ "siteId": "…", "state": "deleted" }`.
A `PUT` within the 30 days brings it back with its data.

### `POST /engine/v1/sites/list`

Body `{}`. Answer `{ "sites": [ { "siteId": "…", "state": "on" | "off" | "deleted", "configHash": "…",
"scopeVersion": 1 } ] }`, for the platform's daily reconcile.

### `POST /engine/v1/sites/{siteId}/findings/{findingId}/answer`

Body `{ "answer": "accept" | "reject" }`. `accept` makes the page state the finding was about the new baseline and
closes the finding; `reject` marks it rejected and keeps the baseline (staff follow up). Emits `finding.updated`.

### `POST /engine/v1/sites/{siteId}/findings/{findingId}/retest`

Body `{}`. Opens a `vakt-retest` task for the finding's page. At most three a day per site, else
`429 retest_limit`. Answer `{ "findingId": "…", "retest": "queued" }`. The result comes as `finding.updated`.

## 6. Routes on the `sec` build

### `POST /engine/v1/security-checks`

```json
{ "orderId": "uuid", "orgId": "uuid", "hosts": ["eksempel.no", "www.eksempel.no"], "profile": "passive",
  "window": { "start": "2026-12-10T08:00:00Z", "end": "2026-12-12T16:00:00Z" },
  "authorisationHash": "<sha256 hex of the accepted authorisation text>",
  "contact": { "name": "Kari Nordmann", "phone": "+4799999999" } }
```

- Refused `409 outside_window` before `window.start` or after `window.end`; the window is at most 14 days.
- Refused `409 profile_disabled` for `standard` while `ARTEX_SEC_STANDARD_ENABLED` is not `1`.
- Refused `409 budget_exhausted` at the engine's monthly ceiling.
- Creates one ARTEX company named `order-<orderId>` with exactly `hosts` as its scope, and one task from the
  profile's template (`sikkerhetssjekk-passive` or `sikkerhetssjekk-standard`) with `target_gate` on, the hosts
  pinned, the template's intercept rules, and `timeout_seconds` = seconds until `window.end`. Starts it.
- Answer `{ "orderId": "…", "state": "started" }`. A repeat for a started order answers the same.

### `POST /engine/v1/security-checks/{orderId}/stop`

Body `{ "by": "customer" | "staff" }`. Stops the task now: its context is cancelled, running tool calls end, and the
task is marked `failed` with the reason `stopped`. Final. Answer `{ "orderId": "…", "state": "stopped" }`.

### `POST /engine/v1/security-checks/{orderId}/retest`

Body `{ "findingId": "…", "retestUntil": "2027-01-15T00:00:00Z" }`. Starts ARTEX's retester for one finding of the
order. Refused `409 retest_window_over` after `retestUntil`, or when `retestUntil` is more than 60 days after the
order's window ended. Answer `{ "findingId": "…", "retest": "queued" }`.

## 7. Events

`{ "id", "type", "version": 1, "siteId" | "orderId", "orgId", "at", "data" }`. `engine.*` events carry neither id.

| Type | `data` |
| --- | --- |
| `check.result` | `{ "check", "status", "code", "params", "evidence", "measured" }`, sent only when a check's status or code changes from its last run, and for every run of a check that has never run. `status` is one of `ok warn fail info skipped deferred error` |
| `site.suspect_down` | `{ "url", "cause": "dns" \| "tls" \| "timeout" \| "http_5xx" \| "http_4xx_on_start", "attempts": [ { "at", "status", "error" } ] }` after two failures one minute apart |
| `site.up_again` | `{ "url", "since" }`, the time of the first failure |
| `finding.opened`, `finding.updated` | `{ "findingId", "verdict": "injected" \| "owner_change" \| "unclear", "code", "params", "evidence", "state": "open" \| "accepted" \| "rejected" \| "closed", "retest": null \| "queued" \| "still_there" \| "gone" }` |
| `baseline.ready` | `{ "watchedPages": [url], "forms": [ { "page", "formIndex", "fields": ["name", "email", "message"], "captcha": false } ] }` |
| `usage` | `{ "day": "2026-12-03", "kind": "triage" \| "retest" \| "security", "tokensIn", "tokensOut", "costUsd" }`, one per site or order and day, sent when the day closes or the task ends |
| `engine.degraded`, `engine.recovered` | `{ "failing", "total", "share" }` |
| `security.status` | `{ "state": "started" \| "finished" \| "stopped" \| "failed", "reason" }` |
| `security.finding` | `{ "findingId", "name", "vulnclass", "severity", "confidence", "status", "summary", "evidence", "url" }`, ARTEX's finding as it stands, for staff review only |
| `security.retest` | `{ "findingId", "outcome": "reproduced" \| "fixed" \| "inconclusive" }` |

`evidence` is an object of at most 4 kB:
`{ "url": "…", "quotes": [ { "text": "…", "where": "script src" } ], "screenshot": "<evidenceId>" | null }`.
A quote is one line cut to 300 characters, with e-mail addresses and phone numbers masked.

### Checks (`check.result`)

| `check` | Codes |
| --- | --- |
| `up` | `site_up`, `site_down` (params `cause`, `status`) |
| `tls` | `tls_ok`, `tls_expires_soon` (warn under 14 days, fail under 3, params `daysLeft`, `notAfter`), `tls_invalid` (params `reason`) |
| `domain` | `domain_ok`, `domain_expires_soon` (params `daysLeft`, `expires`), `domain_unknown` (skipped) |
| `content` | `content_same`, `content_changed` (params `page`, `added`: lists of new script hosts, iframe hosts, hidden links, spam words, `cloaked`) |
| `links` | `links_ok`, `broken_links` (params `broken`: up to 50 `{ "from", "to", "status" }`, `checked`) |
| `forms` | `form_ok`, `form_failed` (params `page`, `formIndex`, `reason`), `form_has_captcha` (skipped), `form_unsafe_fields` (skipped) |
| `software` | `software_current`, `cms_outdated`, `plugin_outdated` (params `items`: `{ "name", "version", "latest", "where" }`), `software_unknown` (info) |
| `headers` | `headers_ok`, `header_missing` (warn, params `missing`) |

`content_changed` is never shown to a customer by itself: it opens a `vakt-triage` task, whose verdict comes as
`finding.opened`. A finding's verdict is `injected` or `owner_change` only when every quote it rests on is found in
the page state the engine stored; otherwise it is `unclear`. A spent budget gives `unclear` with
`params.reason = "budget"`.

## 8. Manners on the vakt build

- The user agent of every request is `ARTEX_ENGINE_USER_AGENT`.
- At most one request a second per host, at most two hosts at a time per worker.
- `up` every 5 minutes with jitter, `tls` and `content` daily, `domain`, `links`, `forms`, `software`, `headers`
  weekly. A site's first run of each is spread over its first hour.
- `links` honours robots.txt and stops at 200 pages. The other checks read only the pages in the site's config.
- Page bodies are not stored. A baseline keeps the facts the diff needs (title, meta robots, canonical, the hosts of
  scripts and iframes, the outbound and hidden links, a text fingerprint), and evidence keeps the quoted lines.
- When more than a fifth of the sites that are on fail `up` in the same minute, the engine sends
  `engine.degraded` and holds `site.suspect_down` for that minute.
- Every outgoing request is logged with its site or order id and kept 30 days.
