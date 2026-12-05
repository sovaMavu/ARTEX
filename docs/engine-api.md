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
| `ARTEX_VAKT_SITE_MONTHLY_TOKENS` | Token cap per site and calendar month for triage and retest tasks (vakt). Unset: no cap; `0` is a cap of zero |
| `ARTEX_ENGINE_MONTHLY_TOKENS` | Token ceiling for the whole engine per calendar month. Unset: no ceiling |
| `ARTEX_SEC_STANDARD_ENABLED` | `1` lets the sec build accept the `standard` profile; anything else refuses it with `profile_disabled` (only `passive` runs). Unset by default |
| `ARTEX_ENGINE_USER_AGENT` | Not read by the engine: it sends no request to a site itself. The web-runner's `RUNNER_USER_AGENT` is the user agent of every probe (default `WebtogetVakt/1.0 (+https://webtoget.no/vakt#robot)`); `ARTEX_TARGET_USER_AGENT` is ARTEX's own for task traffic outside the runner |
| `ARTEX_VAKT_SCOPE_TEST_CIDRS` | **Test setups only, never in a deploy.** Comma-separated CIDRs added to the `cidrs` of every site scope file and accepted as a site `host`, so an end-to-end test can watch a site on a private network. The engine logs a warning at start when it is set |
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
- A body over 256 kB is refused with `413 {"error":{"code":"body_too_large"}}` before the signature is checked.
- Refused with `401 {"error":{"code":"bad_signature"}}`: a missing or malformed header, a time more than 300 seconds
  from the engine's clock, a wrong signature, or a header already accepted in the last 10 minutes (replay).
- `testdata/engine-signature-vector.json` is made by the platform's signer. The engine's tests accept every case at
  the vector's `now` and refuse it with one byte of the body changed. The platform checks the same file.

## 3. Common rules

- Request and answer bodies are JSON (`content-type: application/json`), camelCase keys.
- An error is `{"error":{"code":"<snake_case>"}}` with a 4xx or 5xx status, never a sentence. A fault of the engine itself is
  `500 internal`; a path no route has is `404 not_found` (after the signature check).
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

`sites` (the sites that are on) on the vakt build only. `tokensCeiling` is `null` when no ceiling is set.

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
A `PUT` within the 30 days brings it back with its data. A `DELETE` of a site the engine does not know answers the same.
A `PUT` with another `orgId` or `host` than the stored one starts the site over: nothing of the old one carries over.

### `POST /engine/v1/sites/list`

Body `{}`. Answer `{ "sites": [ { "siteId": "…", "state": "on" | "off" | "deleted", "configHash": "…",
"scopeVersion": 1 } ] }`, for the platform's daily reconcile.

### `POST /engine/v1/sites/{siteId}/findings/{findingId}/answer`

Body `{ "answer": "accept" | "reject" }`. `accept` makes the page state the finding was about the new baseline and
closes the finding; `reject` marks it rejected and keeps the baseline (staff follow up). Emits `finding.updated`.
Answer `{ "findingId": "…", "state": "accepted" | "rejected" }`. The same answer again changes nothing; another answer to a
finding that is no longer open is `409 finding_not_open`. A finding the feed has not opened yet is `404 not_found`.

### `POST /engine/v1/sites/{siteId}/findings/{findingId}/retest`

Body `{}`. Opens a `vakt-retest` task for the finding's page. At most three a day per site, else
`429 retest_limit` (UTC days). `409 site_off` when the site is not on. Answer `{ "findingId": "…", "retest": "queued" }`; a
retest already queued answers the same. The result comes as `finding.updated`: `retest` `still_there` when any item
the finding was about is still on the page, `gone` (and `state: "closed"`) when none is, `null` when the page could not
be read.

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
  pinned name-only (the recording proxy makes the connection; a CDN address rotates), the template's intercept rules,
  and `timeout_seconds` = seconds until `window.end`. Starts it. Any host that is not pinned — a bare IP, an IP range,
  another subdomain — is held by the target gate for a person on the sec console, and a timeout never approves one, so
  the scope limit of SPEC 5.4 holds without a task-level rule.
- On the `standard` profile a global intercept rule set (action `ask`, timeout action `deny`) holds a
  state-changing request for a person. ARTEX's rule matching cannot name "a request that changes state" exactly; the
  closest it supports is the request's method as it appears in the tool input, so the rules match the common ways an
  agent issues a `POST`, `PUT` or `PATCH` (curl/wget, a client library, a declared method). `DELETE` keeps ARTEX's
  stronger built-in **deny**. A method the rules do not recognise, or a verb built at run time, is a known gap of this
  text match; the scope gate still holds every call to a host that is not the target.
- Answer `{ "orderId": "…", "state": "started" }`. A repeat for a started order answers the same.
- `hosts` is 1–8 lower-case domains or IP literals; anything else is `400 invalid_body`.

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
| `check.result` | `{ "check", "status", "code", "params", "evidence", "measured" }`, sent only when a check's status or code changes from its last run, and for every run of a check that has never run. `status` is one of `ok warn fail info skipped deferred error`. A run that could not measure is `error` with code `check_error` (`params.reason`: the runner's or the network's code). `up` is reported only when it is confirmed: its first `ok` run, the second failure that opens `site.suspect_down`, and the run that sends `site.up_again` |
| `site.suspect_down` | `{ "url", "cause": "dns" \| "tls" \| "timeout" \| "http_5xx" \| "http_4xx_on_start", "attempts": [ { "at", "status", "error" } ] }` after two failures one minute apart; a refused or reset connection counts as `timeout` |
| `site.up_again` | `{ "url", "since" }`, the time of the first failure |
| `finding.opened`, `finding.updated` | `{ "findingId", "verdict": "injected" \| "owner_change" \| "unclear", "code", "params", "evidence", "state": "open" \| "accepted" \| "rejected" \| "closed", "retest": null \| "queued" \| "still_there" \| "gone" }` |
| `baseline.ready` | `{ "watchedPages": [url], "forms": [ { "page", "formIndex", "fields": ["name", "email", "message"], "captcha": false } ] }` |
| `usage` | `{ "day": "2026-12-03", "kind": "triage" \| "retest" \| "security", "tokensIn", "tokensOut", "costUsd" }`, sent when a task ends, with the totals of that site or order, day (UTC) and kind so far: a later event for the same site, day and kind replaces an earlier one. `costUsd` is priced from `ARTEX_ENGINE_PRICE_*` |
| `engine.degraded`, `engine.recovered` | `{ "failing", "total", "share" }`: the up probes of that minute that failed, all up probes of that minute, and their ratio |
| `security.status` | `{ "state": "started" \| "finished" \| "stopped" \| "failed", "reason" }` |
| `security.finding` | `{ "findingId", "name", "vulnclass", "severity", "confidence", "status", "summary", "evidence", "url" }`, ARTEX's finding as it stands, sent on its first appearance and again when its status, severity or summary changes, for staff review only |
| `security.retest` | `{ "findingId", "outcome": "reproduced" \| "fixed" \| "inconclusive" }` |

On the vakt build `evidence` is an object of at most 4 kB:
`{ "url": "…", "quotes": [ { "text": "…", "where": "script src" } ], "screenshot": "<evidenceId>" | null }`.
A quote is one line cut to 300 characters, with e-mail addresses and phone numbers masked.

On `security.finding` (sec build) `evidence` is instead ARTEX's own evidence text, with e-mail
addresses and phone numbers masked (SPEC 10.3) and cut to 3.5 kB, and `summary` is likewise masked;
`confidence` is ARTEX's machine proof state (`verification_status`: `verified`, `unverified`, `blocked`,
`not_assessed`, `false_positive`), since ARTEX keeps no numeric confidence; `url` is the first URL in the
finding's evidence or summary, or the first authorised host when there is none.

### Checks (`check.result`)

| `check` | Codes |
| --- | --- |
| `up` | `site_up`, `site_down` (params `cause`, `status`) |
| `tls` | `tls_ok`, `tls_expires_soon` (warn under 14 days, fail under 3, params `daysLeft`, `notAfter`), `tls_invalid` (params `reason`) |
| `domain` | `domain_ok`, `domain_expires_soon` (params `daysLeft`, `expires`), `domain_unknown` (skipped) |
| `content` | `content_same`, `content_changed` (params `page`, `added`: lists of new script hosts, iframe hosts, hidden links, spam words, `cloaked`) |
| `links` | `links_ok`, `broken_links` (params `broken`: up to 50 `{ "from", "to", "status" }`, `from` null for the start URL; `checked`) |
| `forms` | `form_ok`, `form_failed` (params `page`, `formIndex`, `reason`), `form_has_captcha` (skipped), `form_unsafe_fields` (skipped) |
| `software` | `software_current`, `cms_outdated`, `plugin_outdated` (params `items`: `{ "name", "version", "latest", "where" }`), `software_unknown` (info) |
| `headers` | `headers_ok`, `header_missing` (warn, params `missing`) |

`content_changed` is never shown to a customer by itself: it opens a `vakt-triage` task, whose verdict comes as
`finding.opened`. A finding's verdict is `injected` or `owner_change` only when every quote it rests on is found in
the page state the engine stored; otherwise it is `unclear`. A spent budget gives `unclear` with
`params.reason = "budget"`. The engine's `params.reason` values on an `unclear` finding: `budget` (no task
started), `no_verdict` (the task ended without a verdict), `quote_missing` (a quote is not in the stored page).
`params.added` lists `scriptHosts`, `iframeHosts`, `hiddenLinks`, `spamWords` and `cloaked`; a `cloaked` item is
`<kind>:<value>` (`script:`, `iframe:`, `link:`, `hidden:`, `spam:`) for what only the search crawler is shown.

## 8. Manners on the vakt build

- The user agent of every request is the web-runner's `RUNNER_USER_AGENT`.
- At most one request a second per host, at most two hosts at a time per worker.
- `up` every 5 minutes with jitter, `tls` and `content` daily, `domain`, `links`, `forms`, `software`, `headers`
  weekly. A site's first run of each is spread over that check's own interval, at most an hour, so `up` runs within five minutes.
- `links` honours robots.txt and stops at 200 pages. The other checks read only the pages in the site's config.
- Page bodies are not stored. A baseline keeps the facts the diff needs (title, meta robots, canonical, the hosts of
  scripts and iframes, the outbound and hidden links, a text fingerprint), and evidence keeps the quoted lines.
- When more than a fifth of the sites that are on fail `up` in the same minute, the engine sends
  `engine.degraded` and holds `site.suspect_down` for that minute. It takes at least three failing sites: one or two say nothing about
  the engine's network, and the platform's own fetch covers them. A held site is confirmed by its next two failures
  once the engine has recovered.
- Every outgoing request is logged with its site or order id and kept 30 days.

## 9. Inside the vakt build

For the web-runner and for staff reading the console; the platform sees none of it.

- **Probes.** The engine calls the runner at `POST {ARTEX_WEB_RUNNER_URL}/tools/{tool}` with
  `Authorization: Bearer {ARTEX_WEB_RUNNER_TOKEN}`, the tool input as body and `"scope": "site-<siteId>"`. Before a
  site's probes it writes `{ARTEX_SCOPE_DIR}/site-<siteId>.json`: the task scope file's schema and HMAC
  (`server/scopeexport.go`), with `"site_id": "<siteId>"` in place of `task_id`, `engagement` `site-<siteId>`,
  `domains` = the host and its `www.` form (an IP host: none), `cidrs` = `ARTEX_VAKT_SCOPE_TEST_CIDRS`. Turning the
  site off or deleting it removes the file, so the runner refuses the site from then on.
- **Request log.** Every runner call of a check run is stored with the run (`vakt_results.requests`, 30 days).
- **Each site** has its own ARTEX company `site-<siteId>` whose scope is the same hosts.
- **Triage and retest** run as ARTEX tasks named `vakt-triage <host>` and `vakt-retest <host>`: the site's company,
  coverage off, a 30-minute timeout, the target gate on, and the site's hosts pinned on every port through approved
  request rows, as a person's approval pins them. The pins are name-only (as behind the egress proxy): CDN addresses
  rotate, and the web-runner checks the scope by name and pins the address per call. The task description is the prompt of agent `vakt_triage` or
  `vakt_retest` (seeded from `BuiltinPromptSeeds()`, editable in the console's agent management) filled with the
  page, the new items and the scope to pass. The agent passes `"scope": "site-<siteId>"` to the `web_runner` tools: a
  description is written before its task has an id, and ARTEX shows a worker no task id. The task's own
  `<taskId>.json` scope file holds the same hosts.
- **Tools.** On the vakt build every agent of the process reaches websites only through `mcp__web_runner__*`
  (`guard.RestrictTools(vakt.AllowTool)`): Bash, shells, WebFetch, web search, every other MCP server, custom and
  platform tools are blocked before any rule or gate; ARTEX's own store tools and local file tools pass.
- **Watched pages** picked at baseline are the start page and the first `internalLinks` entry that looks like the
  contact page.
- **The `web_runner` MCP server** (`{ARTEX_WEB_RUNNER_URL}/mcp`, bearer header) is seeded once when absent; its
  tools are unlocked only by the skills `vakt-triage` and `vakt-retest`, which the engine makes visible to the
  worker agent.
- **Verdicts.** The agent records one finding: `vulnclass` `content_injected`, `content_owner_change` or
  `content_unclear`, and in `evidence` one line per quote, `> ` followed by text copied from one `quotables` entry of
  `page_snapshot`. The engine checks each quote against the page facts it stored, then pauses the task and sends
  `finding.opened` (or, for a retest, `finding.updated`) and `usage`.
