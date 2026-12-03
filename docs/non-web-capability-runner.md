# Non-Web Capability Runner — Implementation Specification

Status: Draft for implementation
Date: 2026-11-09
Phase 1: external network reconnaissance
Related code: `server/assembly.go`, `server/mcpdiscover.go`, `server/customtool.go`, `db/task_scope.go`, `db/assets.go`, `db/config.go`, `guard/guard.go`

This document specifies a separate, typed tool service — `kali-runner` — that adds network, Active Directory, and cloud capabilities to ARTEX without embedding another offensive framework. Phase 1 delivers the external-network pack. The runner, scope model, artifact model, and observation contract are designed so the AD and cloud packs are additive rather than a rewrite.

---

## 0. Decision summary

| Decision | Choice | Reason |
| --- | --- | --- |
| Offensive framework | None; build a thin typed runner | No HexStrike dependency, no generic command bridge, small auditable surface |
| Runner placement | Separate container/service | Isolation from ARTEX secrets, DB, LLM credentials, and web toolchain |
| Transport | MCP Streamable HTTP + bearer token | Already supported by ARTEX (`transport=http`, `env` map doubles as headers) |
| Runner stack | Python 3.12 + FastMCP, Kali base image | Fast tool packaging; typed schemas; offensive tools are Python/CLI |
| Tool surface | ~7 tools in Phase 1, ~20 across all packs | Agent composes primitives; no 151-wrapper surface |
| Execution model | Async jobs with bounded `wait_s` | Long scans must not block the agent loop or MCP request |
| Scope enforcement | Signed per-task scope file, enforced in runner | Hard boundary independent of the agent and prompt injection |
| Output handling | Structured observations + artifact files | Small model context, full evidence on disk |
| Data ingestion | Observation envelope parsed by ARTEX | DB gets full data; model gets a bounded summary |
| Deployment | One runner per engagement | Avoid cross-client scope and artifact mixing |

---

## 1. Problem

ARTEX already has the orchestration layer: MCP client (stdio/HTTP/SSE), per-agent tool visibility, skill-gated MCP servers, approval/intercept rules, asset storage, findings, and reporting. The agent can also run `nmap` through Bash today.

That is not enough for non-web work because:

1. **No typed contracts.** Bash output is free-form; the model must parse banners, XML, and LDIF in context.
2. **No hard scope.** `guard` records commands but does not enforce a network authorization boundary; `task_scope` is a coverage denominator, not an egress firewall.
3. **No non-web evidence.** Findings/reporting are oriented around HTTP traffic and screenshots.
4. **No AD/cloud data model.** Assets are `root_domain`, `ip`, `subdomain`, `app`, `service`, `endpoint`; there are no users, computers, groups, shares, sessions, trusts, credentials, cloud resources, or IAM principals.
5. **No isolation.** Running offensive tools inside the ARTEX container gives them the app's environment, DB credentials, LLM keys, and control-plane network position.

The runner fixes 1–5 without replacing ARTEX.

---

## 2. Goals and non-goals

### Goals

- G1. Add typed network reconnaissance: nmap, DNS, TLS, SNMP, SMB, LDAP, SSH.
- G2. Enforce target scope in the runner, not only in the prompt.
- G3. Capture raw artifacts and hashes as evidence.
- G4. Gate noisy, credential-based, or destructive actions through ARTEX approvals.
- G5. Provide a stable contract that AD and cloud packs reuse.
- G6. Keep the existing web workflow unchanged.

### Non-goals (Phase 1)

- Autonomous exploitation, lateral movement, or persistence.
- A generic `run_command`/`run_tool` endpoint.
- Full AD attack-path graph and BloodHound UI.
- Cloud write actions or IAM privilege escalation.
- Replacing the web toolchain or the existing `Bash` tool.
- Multi-tenant runner shared across clients.
- A durable job database (jobs are in memory; artifacts are durable).

---

## 3. Architecture

```
┌──────────────────────────────────────────────────────────────┐
│ ARTEX                                                        │
│  LLM / planner / worker                                      │
│  MCP client  ── Streamable HTTP + Bearer ──┐                 │
│  task_scope ──► scope exporter ──► /scopes/<task>.json       │
│  assets / findings / reports ◄── observations               │
└──────────────────────────────────────────────┼───────────────┘
                                               │ control network
┌──────────────────────────────────────────────▼───────────────┐
│ kali-runner                                                  │
│  MCP server (FastMCP)                                        │
│  auth → scope → job manager → tool handler → parser          │
│  artifact writer + manifest + audit log                      │
└──────────────────────────────────────────────┬───────────────┘
                                               │ engagement network
                                        targets / VPN / lab
```

### Data flow

1. A task is created and its scope is written to `task_scope`.
2. ARTEX's scope exporter writes a signed `data/scopes/<task_id>.json`.
3. The agent loads the `network-recon` skill; ARTEX unlocks the `kali_runner` MCP tools.
4. The agent calls e.g. `net_nmap` with `task_id`, `target`, and a fixed profile.
5. The runner verifies the bearer token, loads and verifies the task scope, authorizes the target, and queues a job.
6. The tool runs with a bounded timeout; stdout/stderr and raw output are written to the artifact directory.
7. The runner parses the raw output into observations and returns a compact envelope.
8. ARTEX's observation hook ingests `ip`/`service` observations into assets; the model sees the summary.
9. The agent records findings with artifact references; reporting uses the same evidence model.

---

## 4. Runner service

### 4.1 Runtime and packaging

- Base: `kalilinux/kali-rolling`, pinned by digest. Do not use `latest`.
- Python 3.12 virtualenv at `/opt/runner`.
- Dependencies pinned in `runner/requirements.lock` or `pyproject.toml` + lock file:
  - `fastmcp` (Streamable HTTP server)
  - `uvicorn`
  - `pydantic`
  - parser/test dependencies (`pytest`, `defusedxml` if XML parsing is exposed to untrusted input)
- Tool packages installed in one image layer and version-verified at build time:
  - `nmap`, `dnsutils`, `testssl.sh`, `onesixtyone`, `snmp`, `smbmap`, `samba-common-bin`, `ldap-utils`, `ssh-audit`
  - `enum4linux-ng`
  - Phase 2: `netexec`, `impacket-scripts`, `kerbrute`, `certipy-ad`, `bloodhound.py`
- Run as a non-root UID (e.g. 10001). The image must not contain a shell wrapper that accepts arbitrary commands.
- Expose only `8899` on the container network. Do not publish the port to the host.
- Endpoints:
  - `POST /mcp` — MCP Streamable HTTP.
  - `GET /healthz` — liveness only, no tool data, no auth required on the control network.
  - Optional `GET /metrics` — Prometheus metrics, control network only.

### 4.2 Configuration

| Env var | Required | Default | Purpose |
| --- | --- | --- | --- |
| `RUNNER_TOKEN` | yes | — | Bearer token for MCP; 32+ random bytes |
| `RUNNER_SCOPE_KEY` | yes | — | Base64-encoded 32-byte HMAC key for scope files |
| `SCOPE_DIR` | no | `/scopes` | Read-only directory of `<task_id>.json` scope files |
| `ARTIFACT_ROOT` | no | `/artifacts` | Writable artifact root |
| `MAX_CONCURRENT_JOBS` | no | `4` | Global job concurrency |
| `MAX_JOBS_PER_TASK` | no | `2` | Per-task concurrency |
| `DEFAULT_TIMEOUT_S` | no | `600` | Default job timeout |
| `MAX_TIMEOUT_S` | no | `3600` | Hard job timeout |
| `MAX_OUTPUT_BYTES` | no | `1048576` | Cap for model-facing output |
| `JOB_RETENTION_S` | no | `86400` | In-memory job retention |
| `DNS_RESOLVERS` | no | system | Comma-separated resolvers allowed for `net_dns` |
| `LOG_LEVEL` | no | `info` | `debug|info|warn|error` |
| `TOOL_PACKS` | no | `net` | Enabled packs: `net`, later `ad`, `cloud` |
| `HOME` | no | `/tmp` | Writable home for tools on a read-only rootfs |

Secrets (`RUNNER_TOKEN`, `RUNNER_SCOPE_KEY`) are injected from `.env` or Docker secrets. They are never written to artifacts or logs.

### 4.3 MCP endpoint and auth

- Every request to `/mcp` must carry `Authorization: Bearer <RUNNER_TOKEN>`.
- Compare with `secrets.compare_digest`; return `401` with no detail on failure.
- Reject requests without a JSON-RPC body, unknown methods, and oversized bodies.
- Do not enable CORS.
- Do not expose a `/tools` REST endpoint; MCP is the only tool surface.
- The runner trusts ARTEX for caller identity but still enforces scope per `task_id`. A stolen token does not bypass scope.

### 4.4 Job model

All scan tools are jobs, even when they finish quickly.

```
POST tool call
  → validate schema + scope
  → create job (ULID)
  → spawn subprocess in its own process group
  → return {"state":"queued|running","job_id":"..."} or the final envelope
       if the job completes within wait_s
```

- Input field `wait_s` (integer, 0–120, default 30): how long the tool call may block before returning a `running` state. `wait_s=0` returns immediately.
- `job_wait(job_id, timeout_s=30)` blocks up to 60 seconds and returns the final envelope or the current state.
- `job_cancel(job_id)` sends `SIGTERM` to the process group, waits 5 seconds, then `SIGKILL`; returns the final state.
- Job states: `queued`, `running`, `succeeded`, `failed`, `cancelled`, `timed_out`.
- Jobs are kept in memory for `JOB_RETENTION_S`; artifacts and `result.json` are the durable record.
- Enforce `MAX_CONCURRENT_JOBS` and `MAX_JOBS_PER_TASK`; excess requests return `RATE_LIMITED` with a `retry_after_s` hint.
- Every job runs with `start_new_session=True`; kill the whole process group, never just the parent.
- Default timeouts:
  - nmap discovery/top100/top1000: 600 s
  - nmap full TCP: 1800 s
  - DNS/TLS/SSH/SNMP/SMB/LDAP: 300 s
- On runner restart, in-flight jobs are lost; the agent must retry. Artifacts already written remain valid.

### 4.5 Scope enforcement

The scope file is the hard authorization boundary. The agent cannot widen it; only ARTEX writes it.

**File location:** `$SCOPE_DIR/<task_id>.json`.

**Verification:** HMAC-SHA256 over canonical JSON (sorted keys, no insignificant whitespace, `signature` field removed), decoded with `RUNNER_SCOPE_KEY`. Reject invalid, expired, future-dated, or missing files.

**Reload:** read the file on every tool call (small file), or cache for at most 5 seconds keyed by mtime+size. Scope changes must take effect without restarting the runner.

**Matching rules:**

- IP target: must be inside an allowed `ips` entry or `cidrs`; must not be in `excludes`.
- CIDR target: the entire CIDR must be contained in an allowed CIDR; reject if the target expands beyond the scope or exceeds `max_hosts`.
- Hostname target:
  - must match an allowed domain exactly, or a wildcard entry (`*.example.com` matches subdomains, not the apex);
  - resolve all A/AAAA records; block if any resolved address is a blocked address;
  - the domain match authorizes the resolved addresses for this call; record the resolved IPs in the artifact/summary.
- `excludes` wins over allows, for both domains and networks.
- `exclude_ports` is applied after target authorization.
- `policy.max_rate` is an upper bound; the runner uses `min(requested, policy.max_rate)`.
- `policy.allow_syn`, `allow_os_detect`, `allow_axfr` must be true for those request flags.
- `max_hosts` caps a CIDR scan (default 4096); a larger target is rejected with a hint to split the range.
- Expired scope: deny with `SCOPE_EXPIRED`; do not fall back to the last known file.
- Missing scope file: deny all tools except `job_wait`/`job_cancel`.

**Always blocked, regardless of scope:**

- `127.0.0.0/8`, `::1/128`
- `169.254.0.0/16`, `fe80::/10` (including `169.254.169.254`)
- `224.0.0.0/4`, `ff00::/8`
- `0.0.0.0/8`, `::/128`
- multicast/broadcast addresses
- the runner's own container address and its default gateway, unless explicitly present in the scope as a target (normally never)

RFC1918 addresses are allowed only when covered by a `cidrs`/`ips` entry. Do not block them globally: internal AD engagements need them.

**DNS rebinding:** resolve once per authorization, pass the resolved IP to tools that accept IPs (nmap, enum4linux-ng, ssh-audit, snmpwalk). For tools that require a hostname (LDAP TLS, Kerberos in Phase 2), validate all resolved addresses and document the TOCTOU window; Phase 2 can pin via a job-local `HOSTALIASES` file.

**Scope example:**

```json
{
  "schema": "artex.scope.v1",
  "task_id": 42,
  "company_id": 7,
  "engagement": "acme-q4",
  "domains": ["example.com", "*.example.com"],
  "ips": ["203.0.113.10"],
  "cidrs": ["10.10.0.0/16"],
  "excludes": ["10.10.5.0/24", "admin.example.com"],
  "exclude_ports": [22, 3389],
  "policy": {
    "max_rate": 500,
    "max_hosts": 4096,
    "allow_syn": false,
    "allow_os_detect": false,
    "allow_axfr": false
  },
  "issued_at": "2026-11-09T10:00:00Z",
  "expires_at": "2026-12-09T10:00:00Z",
  "nonce": "base64url-random",
  "signature": "hmac-sha256:<hex>"
}
```

The scope exporter in ARTEX expands `task_scope` rows of kind `company` through `company_scope` (`domain`, `ip`, `cidr`). `icp` and `keyword` rows are not network scope and are ignored by the runner. Duplicate domains/IPs are normalized and deduplicated.

### 4.6 Artifact store

For task `T` and job `J`:

```
/artifacts/<T>/runner/<J>/
  manifest.json
  result.json
  stdout.txt
  stderr.txt
  <tool-specific raw files>   e.g. nmap.xml, testssl.json, ldap.ldif
```

`manifest.json`:

```json
{
  "schema": "artex.runner.manifest.v1",
  "job_id": "01J...",
  "task_id": 42,
  "tool": "net_nmap",
  "tool_version": "7.95",
  "argv_redacted": ["nmap", "-Pn", "-n", "-sT", "-p", "1-1000", "10.10.0.5"],
  "started_at": "2026-11-09T10:00:00Z",
  "finished_at": "2026-11-09T10:02:11Z",
  "exit_code": 0,
  "files": [
    {"name": "nmap.xml", "bytes": 12345, "sha256": "..."},
    {"name": "result.json", "bytes": 4096, "sha256": "..."}
  ]
}
```

- Write files atomically: write `*.tmp`, `fsync`, rename.
- Hash every file after writing. `result.json` is the full result (`artex.runner.result.v1`) with the complete observation list; the MCP tool result is a bounded view that references it via `result_artifact`.
- Never accept a caller-supplied output path. Path segments are constructed from `task_id`, `job_id`, and fixed names.
- Strip ANSI/OSC/control sequences from `stdout.txt` for human viewing; keep a `stdout.raw` only when a tool emits important raw bytes (e.g. LDIF), or keep the raw bytes in the tool-specific file.
- Cap artifact size per job (default 64 MB); stop writing and mark `truncated: true` when exceeded.
- Artifacts under `data/tasks/<task>/runner/` are visible to the existing file manager. Phase 2 must move credential-bearing artifacts (secretsdump, tickets, hashes) to a restricted path (`data/runner-secure/`) or encrypt them; do not rely on the generic file manager for access control.

### 4.7 Output handling and limits

- Strip ANSI CSI/OSC sequences, null bytes, and control characters except `\n` and `\t`.
- Cap each text field at 4 KB; cap the model-facing `observations` preview at 200 items; cap total model-facing JSON at `MAX_OUTPUT_BYTES` (1 MB default). The full observation list in `result.json` is not subject to the preview cap.
- When capped, set `truncated: true`, `observations_total`, and `observations_truncated`; the full data remains in `result.json` and raw artifacts.
- Never include raw SMB trees, LDAP dumps, or nmap XML in the envelope; parse them.
- Set `warnings` for partial failures (e.g. one host timed out, one script failed) instead of failing the whole job.

### 4.8 Error model

All errors are structured:

```json
{
  "schema": "artex.runner.v1",
  "ok": false,
  "error": {
    "code": "SCOPE_DENIED",
    "message": "target 8.8.8.8 is outside task 42's scope",
    "retryable": false,
    "details": {"target": "8.8.8.8"}
  }
}
```

| Code | HTTP/MCP | Meaning |
| --- | --- | --- |
| `AUTH_FAILED` | 401 | Missing/invalid bearer token |
| `INVALID_ARGUMENT` | tool error | Schema or semantic validation failed |
| `SCOPE_DENIED` | tool error | Target not authorized |
| `SCOPE_EXPIRED` | tool error | Scope file expired |
| `SCOPE_MISSING` | tool error | No scope file for task |
| `RATE_LIMITED` | tool error | Concurrency or rate limit; includes `retry_after_s` |
| `TOOL_MISSING` | tool error | Binary not installed |
| `TOOL_TIMEOUT` | tool error | Job exceeded `timeout_s` |
| `TOOL_FAILED` | tool error | Non-zero exit or parse failure |
| `JOB_NOT_FOUND` | tool error | Unknown/expired job id |
| `ARTIFACT_WRITE_FAILED` | tool error | Disk/permission failure |
| `INTERNAL` | tool error | Unexpected runner error |

A tool error is still a valid MCP result (`isError` semantics handled by the MCP layer); ARTEX should show the code and message to the agent, not a stack trace.

### 4.9 Audit logging

Emit one JSON line per job to stdout:

```json
{"ts":"...","level":"info","task_id":42,"job_id":"01J...","tool":"net_nmap","target":"10.10.0.5","profile":"top1000","decision":"allow","argv_sha256":"...","exit_code":0,"duration_ms":131000,"artifact":"42/runner/01J.../manifest.json"}
```

- Log denials at `warn`, including the reason and the requested target.
- Never log tokens, passwords, hashes, community strings, or raw credential material.
- Do not log full argv when a tool accepts a secret; log `argv_redacted` and `argv_sha256`.
- Retain logs per the deployment's policy; the artifact manifest is the durable audit record.

---

## 5. Tool contracts — Phase 1

### 5.1 Naming and common fields

- MCP server name: `kali_runner` (underscore, stable for skill `mcps:` and intercept rules).
- Tool names: `net_nmap`, `net_dns`, `net_tls`, `net_snmp`, `net_smb`, `net_ldap`, `net_ssh`, `job_wait`, `job_cancel`.
- ARTEX exposes them as `mcp__kali_runner__<tool>`.
- Every scan tool requires `task_id` (integer > 0).
- Every scan tool accepts:
  - `wait_s`: 0–120, default 30.
  - `reason`: optional string, max 500 chars, for the audit log.
- No tool accepts arbitrary command-line arguments, script paths, output paths, or environment variables.

### 5.2 Result envelope

Final result:

```json
{
  "schema": "artex.runner.v1",
  "ok": true,
  "job_id": "01J...",
  "task_id": 42,
  "tool": "net_nmap",
  "started_at": "2026-11-09T10:00:00Z",
  "finished_at": "2026-11-09T10:02:11Z",
  "summary": "1 host up, 3 open TCP ports",
  "observations_total": 3,
  "observations_truncated": false,
  "observations": [
    {"kind": "ip", "ip": "10.10.0.5", "hostnames": ["dc01.corp.local"]},
    {"kind": "service", "ip": "10.10.0.5", "port": 445, "proto": "tcp", "service": "smb", "product": "Windows Server 2019", "version": "10.0"},
    {"kind": "service", "ip": "10.10.0.5", "port": 3389, "proto": "tcp", "service": "ms-wbt-server"}
  ],
  "result_artifact": {"name": "result.json", "path": "42/runner/01J.../result.json", "bytes": 4096, "sha256": "..."},
  "artifacts": [
    {"name": "nmap.xml", "path": "42/runner/01J.../nmap.xml", "bytes": 12345, "sha256": "..."}
  ],
  "truncated": false,
  "warnings": []
}
```

`observations` is a **bounded preview** (max 200) for the model. The complete list, including every host/port from a large scan, is in `result.json`, referenced by `result_artifact`. ARTEX ingests from `result.json`, not from the preview; see §6.4. `truncated` refers to any model-facing field, including the observation preview.

Running result:

```json
{
  "schema": "artex.runner.v1",
  "ok": true,
  "job_id": "01J...",
  "state": "running",
  "poll_with": "job_wait"
}
```

Observation kinds in Phase 1:

| Kind | Fields |
| --- | --- |
| `ip` | `ip`, `hostnames[]` |
| `service` | `ip` or `domain`, `port`, `proto`, `service`, `product?`, `version?`, `extra?` |
| `dns_record` | `name`, `type`, `ttl`, `value` |
| `tls_endpoint` | `host`, `port`, `protocols[]`, `cert{subject,issuer,sans[],not_before,not_after,serial}` |
| `tls_finding` | `host`, `port`, `id`, `severity`, `finding` |
| `snmp_system` | `ip`, `sys_descr`, `sys_name`, `sys_object_id`, `sys_uptime`, `sys_contact`, `sys_location` |
| `smb_share` | `ip`, `name`, `comment?`, `access?` |
| `smb_user` | `ip`, `domain?`, `username`, `rid?`, `enabled?` |
| `smb_group` | `ip`, `domain?`, `name`, `rid?` |
| `smb_password_policy` | `ip`, `min_length?`, `lockout_threshold?`, `lockout_duration?` |
| `ldap_entry` | `dn`, `attributes{key: value|values[]}` |
| `ssh_server` | `ip`, `port`, `banner`, `kex[]`, `enc[]`, `mac[]`, `host_keys[]` |
| `ssh_finding` | `ip`, `port`, `id`, `severity`, `detail` |

Phase 1 ingestion into ARTEX assets handles `ip` and `service` only. Other observations are returned to the agent and may be recorded with existing `insert_assets`/`add_finding` tools; Phase 2 promotes them to first-class entities.

### 5.3 `net_nmap`

Purpose: TCP/UDP discovery and service identification.

```json
{
  "type": "object",
  "additionalProperties": false,
  "required": ["task_id", "target", "profile"],
  "properties": {
    "task_id": {"type": "integer", "minimum": 1},
    "target": {"type": "string", "minLength": 1, "maxLength": 255},
    "profile": {"type": "string", "enum": ["discovery", "top100", "top1000", "full_tcp", "udp_top100", "custom"]},
    "ports": {"type": "string", "pattern": "^[0-9,-]{1,256}$"},
    "rate": {"type": "integer", "minimum": 1, "maximum": 1000},
    "timeout_s": {"type": "integer", "minimum": 30, "maximum": 3600},
    "wait_s": {"type": "integer", "minimum": 0, "maximum": 120, "default": 30},
    "scripts": {"type": "string", "enum": ["none", "safe", "discovery"], "default": "none"},
    "syn": {"type": "boolean", "default": false},
    "os_detect": {"type": "boolean", "default": false},
    "reason": {"type": "string", "maxLength": 500}
  },
  "allOf": [
    {"if": {"properties": {"profile": {"const": "custom"}}}, "then": {"required": ["ports"]}}
  ]
}
```

Command mapping (connect scan by default; `-sS` only when `policy.allow_syn` and `syn=true`):

```text
discovery:   nmap -n -sn --max-rate {rate} -oX -
top100:      nmap -Pn -n -sT --top-ports 100 --max-rate {rate} --host-timeout {timeout}s -oX -
top1000:     nmap -Pn -n -sT --top-ports 1000 --max-rate {rate} --host-timeout {timeout}s -oX -
full_tcp:    nmap -Pn -n -sT -p- --max-rate {rate} --host-timeout {timeout}s -oX -
udp_top100:  nmap -Pn -n -sU --top-ports 100 --max-rate {rate} --host-timeout {timeout}s -oX -
custom:      nmap -Pn -n -sT -p {ports} --max-rate {rate} --host-timeout {timeout}s -oX -
```

Add `-sV --version-light` for service profiles (`top100`, `top1000`, `custom`, `full_tcp`) unless `scripts=discovery`. `os_detect=true` adds `-O --osscan-guess` only when policy allows it. `scripts=safe` adds `--script safe`; `scripts=discovery` adds `--script discovery`. Do not expose arbitrary `--script` names or paths.

Parsing:

- Root `nmaprun`; iterate `host` with `status/@state=up`.
- Addresses: `address[@addrtype=ipv4|ipv6]/@addr`.
- Hostnames: `hostnames/hostname/@name`.
- Ports: `ports/port` with `state/@state=open`; `service/@name`, `@product`, `@version`, `@extrainfo`, `@tunnel`, `@method`, `cpe`. Record `open|filtered` UDP ports as `filtered` with a warning, not as open.
- Scripts: `script/@id`, `script/@output`, cap each at 2 KB; include only for `safe`/`discovery`.
- OS: `os/osmatch/@name`, `@accuracy`; optional, cap 5.

Observations:

- One `ip` per host with all hostnames.
- One `service` per open port; normalize nmap service names to stable inventory names (`microsoft-ds`/`netbios-ssn` → `smb`, `ms-wbt-server` → `rdp`, `http`/`https` → `http`), with `product`/`version` from `-sV`.
- Do not create `service_type=http` assets from nmap alone; use `other` so the web enrichment path can upgrade later.

Artifacts: `nmap.xml`, `nmap.stdout`, `nmap.stderr`, `manifest.json`.

Failure semantics: nmap exit code 1 is `TOOL_FAILED`; "0 hosts up" is success with an empty observation list and a warning. A single host timeout is a warning, not a failure.

### 5.4 `net_dns`

Purpose: DNS records, resolution, and optional zone transfer.

Inputs:

- `task_id`, `target` (domain), `record_types` (array of `A`, `AAAA`, `MX`, `TXT`, `NS`, `SOA`, `CNAME`, `SRV`, `CAA`; default `["A","AAAA"]`), `resolver` (optional; must be in `DNS_RESOLVERS` or scope), `axfr` (bool, default false), `timeout_s`, `wait_s`, `reason`.

Command:

```text
dig +time={timeout} +tries=1 +noall +answer {type} {target} @{resolver}
```

For `axfr=true`, require `policy.allow_axfr` and a domain in scope; use the zone's NS from an SOA query. Run one AXFR per nameserver, cap output, and mark it high-impact in the envelope.

Parsing: `dig` answer lines (`name ttl class type value`); normalize trailing dots; parse MX priority and SRV priority/weight/port. Optional wildcard check: query a random label and report if it resolves.

Observations: `dns_record`; for A/AAAA also emit an `ip` observation with `hostnames` if the target is a host. Do not create assets for every TXT record.

Artifacts: `dns.json`, `dig-<type>.txt`.

### 5.5 `net_tls`

Purpose: TLS configuration and certificate review.

Inputs:

- `task_id`, `target` (`host:port`; port default 443), `profile` (`quick` or `full`), `starttls` (`none`, `smtp`, `imap`, `pop3`, `xmpp`, `ftp`, `ldap`), `timeout_s`, `wait_s`, `reason`.

Command: `testssl.sh --quiet --color 0 --jsonfile <out> --warnings off` plus profile flags (`--protocols`, `--server-defaults`, `--server-preferred`, `--vulnerabilities`, `--headers`, `--certificate`). Use `--ip <resolved-ip> --servername <hostname>` when the target is a hostname to pin DNS.

Parsing: testssl JSON `scanResult` entries with `id`, `severity`, `finding`; certificate details from `certificate`/`server_certificate` sections. Normalize severity (`OK`, `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).

Observations: `tls_endpoint` and `tls_finding`. A weak protocol/cipher produces a `tls_finding`; do not auto-create a report finding.

Artifacts: `testssl.json`, `testssl.log`.

### 5.6 `net_snmp`

Purpose: SNMP system enumeration.

Inputs:

- `task_id`, `target` (IP/host), `version` (`1` or `2c`; `3` returns `NOT_IMPLEMENTED` in Phase 1), `community` (`writeOnly`; default `public`), `timeout_s`, `wait_s`, `reason`.

Command:

```text
snmpwalk -v {version} -t 5 -r 1 -c {community} {target}
```

The runner substitutes `{community}` from the job environment and invokes `snmpwalk` without a shell, so the value is not interpolated by a shell. Redact argv in the manifest. The tool call is still visible in the transcript, so use `public`/task-vault values only; high-value communities and SNMPv3 passphrases move to the Phase 1.5 credential resolver (`snmp.conf` with `defAuthPassphrase`/`defPrivPassphrase`, mode 0600, `SNMPCONFPATH` pointing at the job temp dir).

Parsing: key OIDs (`1.3.6.1.2.1.1.*`) into `snmp_system`; cap at 500 OIDs. If the community is wrong, return `TOOL_FAILED` with a bounded message; do not brute force.

Observations: `snmp_system`, `service` `udp/161`.

Artifacts: `snmpwalk.txt`, `snmp.json`.

### 5.7 `net_smb`

Purpose: SMB service, share, user, group, session, and password-policy enumeration.

Inputs:

- `task_id`, `target` (IP/host), `mode` (`shares`, `users`, `groups`, `sessions`, `policy`, `all`; default `all`), `credential_id` (optional; reserved — Phase 1 returns `NOT_IMPLEMENTED` if supplied), `timeout_s`, `wait_s`, `reason`.

Command:

```text
enum4linux-ng -A -oJ <out.json> {target}
```

Phase 1 uses `enum4linux-ng` for all modes; `nxc smb {target} --shares --users --groups --sessions --pass-pol` is added in Phase 2 when NetExec is installed. Map `mode` to `enum4linux-ng` flags: `shares`→`-S`, `users`→`-U`, `groups`→`-G`, `policy`→`-P`, `all`→`-A`; for `sessions`, use the supported flag if present, otherwise run `-A` and filter the JSON. Phase 1 is **anonymous only**. Authenticated SMB enumeration lands in Phase 1.5 with the credential resolver; do not accept a plaintext password in the tool call.

Parsing: shares (`name`, `comment`, `access`), users (`username`, `rid`, `enabled`), groups, password policy. Do not attempt writes, share uploads, or command execution.

Observations: `service` `tcp/445`, `smb_share`, `smb_user`, `smb_group`, `smb_password_policy`.

Artifacts: `enum4linux.json`, `enum4linux.stdout`.

### 5.8 `net_ldap`

Purpose: Read-only LDAP/AD queries.

Inputs:

- `task_id`, `target` (host), `port` (389/636), `base_dn`, `filter` (default `(objectClass=*)`, max 1024 chars), `attributes` (array; default `["*"]`), `scope` (`base`, `one`, `sub`; default `sub`), `use_tls` (bool), `credential_id` (optional; reserved — Phase 1 returns `NOT_IMPLEMENTED` if supplied), `max_entries` (default 200, max 1000), `timeout_s`, `wait_s`, `reason`.

Command:

```text
ldapsearch -LLL -x -H ldap://{host}:{port} -b {base_dn} -s {scope} -z {max_entries} -l {timeout} {filter} {attributes}
```

For TLS, use `ldaps://` or `-ZZ`; do not set `LDAPTLS_REQCERT=never`. Prefer `ldap://` for anonymous enumeration in Phase 1; document certificate-name issues when connecting by IP. Phase 1 is **anonymous only**; authenticated binds land in Phase 1.5 with the credential resolver.

Parsing: LDIF entries; decode base64 (`::`) values; normalize attribute names; cap entries and value lengths. Reject filters containing null bytes or control characters; do not allow `dn:` or LDIF injection through attribute names.

Observations: `ldap_entry` with a bounded attribute map; summarize counts. Do not dump `nTSecurityDescriptor` or large binary attributes by default; require an explicit attribute request and cap it.

Artifacts: `ldap.ldif`, `ldap.json`.

### 5.9 `net_ssh`

Purpose: SSH banner and algorithm audit.

Inputs: `task_id`, `target`, `port` (default 22), `timeout_s`, `wait_s`, `reason`.

Command: `ssh-audit -j {target}:{port}` (pin to the resolved IP when the target is a hostname; pass the hostname for the banner if needed).

Parsing: `banner`, `kex`, `enc`, `mac`, `host_keys`; map weak algorithms to `ssh_finding`.

Observations: `service` `tcp/22`, `ssh_server`, `ssh_finding`.

Artifacts: `ssh-audit.json`, `ssh-audit.txt`.

### 5.10 `job_wait` and `job_cancel`

`job_wait`:

```json
{
  "type": "object",
  "additionalProperties": false,
  "required": ["job_id"],
  "properties": {
    "job_id": {"type": "string", "pattern": "^[0-9A-HJKMNP-TV-Z]{26}$"},
    "timeout_s": {"type": "integer", "minimum": 1, "maximum": 60, "default": 30}
  }
}
```

Returns the final envelope, or `{"state":"running","job_id":"..."}` when the timeout expires. `job_cancel` takes `job_id` only and returns the final state. `job_wait`/`job_cancel` do not require `task_id`; the job registry enforces ownership by bearer token and job id.

---

## 6. ARTEX integration

### 6.1 MCP registration

Register the runner as a normal MCP server:

- Name: `kali_runner`
- Transport: `http`
- URL: `http://kali-runner:8899/mcp`
- Headers (the `env` map): `{"Authorization":"Bearer <RUNNER_TOKEN>"}`
- Enabled: true
- Timeout: 120 seconds

For Phase 1 this is a manual UI/API step. The `env` map is persisted in Postgres, so the bearer token lives in the ARTEX DB; treat the DB as trusted and rotate the token per engagement. Phase 1.5 can seed the row from `ARTEX_KALI_RUNNER_URL` and `ARTEX_KALI_RUNNER_TOKEN` when both are set, using the same seed-if-absent policy as the browser MCP. Do not overwrite an existing row.

The MCP tool descriptions already receive `mcpUntrustedNote` in `server/assembly.go`; keep that behavior. It is the first line of defense against prompt injection from target banners.

### 6.2 Skill gating and visibility

Add `skills/network-recon/SKILL.md` with frontmatter:

```yaml
---
name: network-recon
description: "Use for authorized external or internal network reconnaissance: host/port discovery, service identification, DNS, TLS, SNMP, SMB, LDAP, and SSH enumeration. Not for web application testing."
mcps: kali_runner
---
```

Because the server is named by a visible skill's `mcps:`, its tools are deferred and unlocked only when the skill loads (see `server/assembly.go`). Add `network-recon` to `builtinSkillVisibility` for `auto`, `pentest`, and `worker` in `db/db.go`, or enable it per agent through the existing skill visibility UI. The skill directory name is what matters (`agent_skill_visibility.skill_name`).

Do not bind the runner directly to every agent. Skill gating keeps the tool surface small and prevents the web-only path from seeing non-web tools.

### 6.3 Scope exporter (new Go code)

Add `server/scopeexport.go` (package `server`; it needs the data directory and config, which `db` does not own) plus a small read-only snapshot method in `db`:

```go
// db package
type ScopeSnapshot struct {
    TaskID    int64
    CompanyID *int64
    Domains   []string
    IPs       []string
    CIDRs     []string
}

func (d *DB) TaskScopeSnapshot(taskID int64) (ScopeSnapshot, error)
```

`TaskScopeSnapshot` reads the task's `task_scope` rows and, for `kind='company'`, joins `company_scope` (`domain` → domains, `ip`/`cidr` → networks). `/32` and `/128` entries are split into `IPs`; wider entries go into `CIDRs`. `icp`/`keyword` are ignored for network authorization. For `root_domain` rows, emit both the apex (`example.com`) and the wildcard (`*.example.com`); for `subdomain` rows, emit the exact host only.

```go
// server package
type ScopePolicy struct {
    MaxRate       int  `json:"max_rate"`
    MaxHosts      int  `json:"max_hosts"`
    AllowSYN      bool `json:"allow_syn"`
    AllowOSDetect bool `json:"allow_os_detect"`
    AllowAXFR     bool `json:"allow_axfr"`
}

type ScopeExporter struct {
    DB     *db.DB
    Dir    string        // e.g. /app/data/scopes
    Key    []byte        // decoded ARTEX_SCOPE_KEY
    TTL    time.Duration
    Policy ScopePolicy   // defaults from env
}

func (e *ScopeExporter) Sync(taskID int64) error
func (e *ScopeExporter) ReconcileActive(ctx context.Context) error
```

`server.ScopeExporter.Sync(taskID int64) error`:

1. Call `TaskScopeSnapshot`.
2. Normalize/dedupe domains and networks; sort them for stable canonical JSON.
3. Build policy defaults from config (`max_rate`, `max_hosts`, `allow_syn`, `allow_os_detect`, `allow_axfr`); per-engagement overrides can be added later.
4. Set `expires_at` to the engagement end or a configured TTL (default 30 days), whichever is sooner.
5. Canonicalize JSON, HMAC-SHA256 with `ARTEX_SCOPE_KEY`, write `data/scopes/<task_id>.json` atomically (tmp + rename, mode 0640). `mkdir -p` the directory at startup.
6. If the task has no network scope, write a valid file with empty allowlists; the runner will deny all scans. Do not omit the file, because a missing file is indistinguishable from a deployment error.

Trigger points:

- Task scope API handlers (`add`/`delete`/`set task scope`) call `Sync` immediately after the DB mutation.
- Task creation and unarchive call `Sync`.
- The task-scope mutation paths inside `db` (`upsertTaskScope`, `AddAutoScope`, `DeleteTaskScope`) are not good places to call a server method. Instead, run a reconciler every 30 seconds over non-archived tasks and rewrite any file whose content changed. The 30-second window is acceptable for authorization changes; immediate API calls cover the interactive path.
- On startup, reconcile all non-archived tasks once.

**Exclusions.** `task_scope` has no exclude kind. Phase 1 reads an optional operator-managed `data/scopes/<task_id>.exclude.json`:

```json
{"domains": ["admin.example.com"], "ips": ["10.10.0.9"], "cidrs": ["10.10.5.0/24"], "ports": [22, 3389]}
```

The exporter merges it into the signed scope. The agent must not be able to write this file. A first-class `task_scope_excludes` table and UI is Phase 1.5. If no exclusion file exists, the signed scope has empty `excludes`.

Config:
- `ARTEX_SCOPE_DIR` (default `/app/data/scopes` inside the container; `./data/scopes` on the host)
- `ARTEX_SCOPE_KEY` (base64, required when the runner profile is enabled; **must equal `RUNNER_SCOPE_KEY`**)
- `ARTEX_SCOPE_TTL` (default `720h`)
- `ARTEX_SCOPE_POLICY_MAX_RATE` (default `500`)
- `ARTEX_SCOPE_POLICY_MAX_HOSTS` (default `4096`)
- `ARTEX_SCOPE_ALLOW_SYN`, `ARTEX_SCOPE_ALLOW_OS_DETECT`, `ARTEX_SCOPE_ALLOW_AXFR` (default `false`)

The host directory `./data/scopes` is mounted read-only into the runner at `/scopes`.

Important: observation ingestion must **not** call `AddAutoScope`. The runner's scope is an authorization boundary; discovered IPs must not silently widen it. Scope only widens through the planner's explicit `add_task_scope` (which then triggers a new signed file).

### 6.4 Observation ingestion (new Go code)

Add `agent/observations.go` and install it as a PostToolUse hook for worker/planner runs that have an `AssetStore` and a task id.

Behavior:

1. Ignore tools not matching `mcp__kali_runner__*`.
2. Parse the result as `artex.runner.v1`.
3. Require `ok == true` and `task_id` equal to the current run task.
4. Resolve `result_artifact.path` under `<data>/tasks/` and require the prefix `<task_id>/runner/`; reject any path containing `..`, an absolute path, or a prefix outside that directory. Verify the file's size and SHA-256 against `result_artifact`, then parse it as `artex.runner.result.v1` with the full `observations` array. If the artifact is missing or invalid, fall back to the bounded inline `observations` and log a warning.
5. For each observation:
   - `ip`: `AssetStore.UpsertIP(UpsertIPReq{IP, BoundDomains, OpenPorts: portsForIP, TaskID})`.
   - `service`: `AssetStore.UpsertOtherService(UpsertOtherServiceReq{IP, Domain, Port, ServiceName, TaskID})`.
   - Other kinds: Phase 1 no-op (they remain in `result.json`). Phase 2 routes them to entities.
6. Deduplicate within a batch (same IP/port once) and rely on the existing upsert uniqueness. Cap ingestion at 50,000 observations per job; log and stop beyond that.
7. Do not alter the tool result; the model already received the bounded envelope.
8. On ingestion error, log it and continue. Do not fail the tool call or block the agent; the asset write is best-effort.

The hook must be wired where the worker has `as *db.AssetStore` and `taskID` (see `agent/worker.go:execute`). If the harness supports only one PostToolUse hook, compose it with the guard hook or call the ingestion function from the existing tool-result path before the guard's attribution logic. Keep it out of `guard` itself: `guard` should not depend on the asset store.

For `service` observations, `service_name` should be lowercased and stable (`smb`, `ssh`, `ldap`, `snmp`, `rdp`, `mssql`, etc.). Port 80/443 from nmap is recorded as `other`; the existing HTTP enrichment can later create the `http` service.

Optional small change: add `Extra map[string]any` to `UpsertOtherServiceReq` and merge it into `assets.extra` so `product`/`version` are persisted. If this is skipped in Phase 1, the data is still in `result.json` and the tool envelope.

### 6.5 Intercept rules

Intercept rules are evaluated for every tool call, including MCP tools, and match `tool_name` or `tool_input` (`db` schema: `match_target`, `match_type`, `pattern`, `action`). Add built-in rules with `ON CONFLICT DO NOTHING`:

| Target | Pattern | Action | Why |
| --- | --- | --- | --- |
| `tool_input` | `"profile"\s*:\s*"full_tcp"` | `ask` | Full-port scans are noisy and slow |
| `tool_input` | `"syn"\s*:\s*true` | `ask` | Raw SYN scans require `NET_RAW` |
| `tool_input` | `"os_detect"\s*:\s*true` | `ask` | OS fingerprinting is noisy |
| `tool_input` | `"axfr"\s*:\s*true` | `ask` | Zone transfer is high-impact |
| `tool_name` | `mcp__kali_runner__net_snmp` | `allow` | Read-only single-community walk |
| Phase 2 | `mcp__kali_runner__ad_secretsdump` | `ask` | Credential extraction |
| Phase 2 | `mcp__kali_runner__ad_spray` | `ask` | Account lockout risk |
| Phase 2 | `mcp__kali_runner__ad_relay` | `deny` | Network poisoning; manual-only |

Use the existing intercept UI for per-task overrides. Do not hard-code these in `guard/guard.go`; the project deliberately keeps destructive-action policy in DB rules.

### 6.6 Assets, findings, and reporting

- Phase 1 writes `ip` and `service` assets. Non-HTTP services use `service_type='other'`, `service_name`, and `port`.
- `ip.open_ports` is merged with `{port, service}` entries; this is what the coverage and asset views already understand.
- The agent records findings with `add_finding`/`report_finding`, citing the runner artifact path and SHA-256 in `evidence`. The existing reporting model already supports non-HTTP findings with command output/log evidence (`docs/vulnerability-traffic-evidence.md` says traffic binding is optional). Do not fabricate traffic bindings for network findings.
- A finding's evidence should include: tool, target, profile, timestamp, artifact relative path, hash, and the key observation. The raw artifact is the source of truth.
- Do not auto-create findings from `tls_finding` or `ssh_finding`; these are observations. The agent decides whether the weakness is in scope and material.

### 6.7 UI

Phase 1 needs no new UI beyond the existing MCP server form and skill visibility toggles. Optional Phase 1.5:

- A runner status card on the MCP server page (last connect, tool count, version).
- An artifact link on task findings that opens the raw file.
- A scope preview on the task page showing what the runner will authorize (read-only).

Phase 2 adds AD/cloud entity views.

---

## 7. Data model

### 7.1 Phase 1

No schema change is required for the network pack. The existing `assets` table and `task_scope` cover it.

If `Extra` is added to `UpsertOtherServiceReq`, migrate with an idempotent `ALTER TABLE assets ADD COLUMN IF NOT EXISTS extra JSONB NOT NULL DEFAULT '{}'` (it already exists) and merge JSON in the upsert. No new table.

### 7.2 Phase 2: entities and edges

Do not widen the web-centric `assets` CHECK constraint with a dozen AD/cloud types. Add a generic graph:

```sql
CREATE TABLE IF NOT EXISTS entities (
    id          BIGSERIAL PRIMARY KEY,
    company_id  BIGINT REFERENCES companies(id) ON DELETE SET NULL,
    task_id     BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    key         TEXT NOT NULL,
    label       TEXT NOT NULL DEFAULT '',
    props       JSONB NOT NULL DEFAULT '{}',
    asset_id    BIGINT REFERENCES assets(id) ON DELETE SET NULL,
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, kind, key)
);

CREATE TABLE IF NOT EXISTS entity_edges (
    id          BIGSERIAL PRIMARY KEY,
    task_id     BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    src_id      BIGINT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    dst_id      BIGINT NOT NULL REFERENCES entities(id) ON DELETE CASCADE,
    kind        TEXT NOT NULL,
    props       JSONB NOT NULL DEFAULT '{}',
    first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (task_id, src_id, dst_id, kind)
);
```

Kinds: `ad_domain`, `ad_user`, `ad_computer`, `ad_group`, `ad_share`, `ad_session`, `ad_trust`, `credential`, `cloud_account`, `cloud_resource`, `iam_principal`, `iam_policy`, `k8s_workload`, `binary`.

Edges: `member_of`, `admin_of`, `session_on`, `trusts`, `can_read`, `can_write`, `assumes`, `attached_to`, `contains`.

`asset_id` links an AD computer or cloud resource to the existing IP/service asset when one exists. This avoids duplicating the network inventory.

### 7.3 Credentials

`task_credentials` currently stores `domain`, `username`, `password`, `source`, `note` per task. Phase 2 needs typed secrets:

- Option A: extend `task_credentials` with `kind` (`password`, `ntlm_hash`, `aes_key`, `kerberos_ticket`, `ssh_key`, `api_key`), `secret` (text), `expires_at`, `metadata JSONB`. Keep the existing columns for backward compatibility; treat `password` as `kind=password`.
- Option B: add `task_secrets` and migrate `task_credentials` into it.

Recommendation: Option A in Phase 2, with a migration that copies existing passwords into `secret` and sets `kind='password'`. The runner receives a `credential_id`, resolves it from a per-task `secrets.json` file (mode 0600) or a dedicated endpoint, and never receives the secret in the tool args. `list_task_credentials` should return metadata only for non-password kinds; the model does not need the secret value.

---

## 8. Skill and prompts

### 8.1 `skills/network-recon/SKILL.md`

Outline:

1. **Authorization gates**
   - Targets must be in the task scope; the runner enforces it.
   - Read the program rules before choosing active profiles.
   - Stop on out-of-scope responses; do not retry with a different target.
2. **Tool selection table**
   - Unknown host → `net_nmap` discovery/top1000.
   - Known host → `net_nmap` top1000/custom, then `net_smb`/`net_ldap`/`net_ssh`/`net_tls`/`net_snmp`.
   - Domain → `net_dns` first; only scan resolved hosts that are in scope.
3. **Rate and noise**
   - Start with `discovery`/`top100`, then `top1000`; use `full_tcp` only with approval.
   - Keep `rate` at or below the scope policy; do not raise it to "go faster".
   - Do not run full TCP on a /16; split into /24s or narrower.
4. **Credentials**
   - Phase 1 is anonymous only for SMB/LDAP. Authenticated enumeration is Phase 1.5 and must use `credential_id`; never paste a password into a tool argument.
   - Do not spray, brute force, relay, or attempt lateral movement in this skill.
5. **Evidence**
   - Every finding cites the artifact path and hash from the tool result.
   - Do not claim a service/version from a banner alone; use `-sV`/parser output.
6. **Stop conditions**
   - Scope denial, IDS/blocking, account lockout risk, unexpected destructive response, or a target that is clearly shared infrastructure.

### 8.2 Agent prompt additions

Keep these in the skill body, not the global prompt, unless the agent is dedicated to non-web work:

- Network services are first-class assets; record `ip`, `port`, `proto`, `service`, and `product/version` when known.
- Do not assume HTTP; check SMB/LDAP/RDP/SSH/SNMP/DNS/TLS explicitly.
- Never scan outside the task scope. The runner's denial is a platform control, not a target defense; do not try to bypass it.
- Prefer read-only enumeration. Credential extraction, relay, spray, and lateral movement require explicit approval and are out of scope for `network-recon`.
- Non-HTTP findings need command output/artifact evidence; traffic binding is optional and must not be fabricated.

---

## 9. Security model

### 9.1 Threats and controls

| Threat | Control |
| --- | --- |
| Prompt injection from target banners | Typed/parsed observations, ANSI stripping, size caps, `mcpUntrustedNote`, no raw HTML/banners in context |
| Agent scans out of scope | Signed scope file, runner-side allowlist, default deny, no scope fallback |
| DNS rebinding | Resolve once, pass resolved IP where possible, validate all A/AAAA, block metadata/link-local |
| Credential leakage | Secret refs, redacted argv/manifest, no secrets in tool results, mode 0600 secret files |
| Container escape | Non-root, read-only rootfs, `cap_drop: ALL`, no Docker socket, no host PID/network, `no-new-privileges` |
| Lateral movement from runner | Separate engagement network, no route to Postgres, ARTEX API requires auth and stays off the runner network, egress firewall for client deployments |
| Resource exhaustion | Per-job timeout, process-group kill, concurrency caps, rate limits, memory/PID limits |
| Supply-chain compromise | Pinned image digest, pinned tool versions, SBOM, image scan, no `latest` |
| Artifact tampering | SHA-256 manifest, atomic writes, restricted write path |

### 9.2 Container hardening

```yaml
cap_drop: [ALL]
# cap_add: [NET_RAW] only if SYN/OS detection is enabled
read_only: true
tmpfs:
  - /tmp:size=512m
  - /run:size=64m
security_opt:
  - no-new-privileges:true
pids_limit: 512
mem_limit: 2g
cpus: 2
```

- No `network_mode: host`.
- No `/var/run/docker.sock`.
- No host PID namespace.
- Run as a non-root user; ensure artifact/scope mounts have the right ownership.
- Mount scope read-only, artifacts read-write, nothing else.
- Do not mount the ARTEX `data/` root; only the scope and task artifact subtrees.

### 9.3 Network placement

- `control` network: ARTEX ↔ runner MCP. Do not attach Postgres.
- Keep `ARTEX_NOAUTH_CIDRS` at its loopback default. Do not add the runner's `control` subnet, or a compromised runner could call the unauthenticated ARTEX API.
- `engagement` network: runner → targets. For a lab or LAN, use a bridge/macvlan/ipvlan as appropriate. For a VPN engagement, run the runner in the VPN namespace/VM.
- Compose cannot provide strict egress filtering on a normal bridge: the runner can reach the internet if the bridge NATs. For client work, run the runner in a dedicated VM or network namespace with an iptables/nftables allowlist (targets + DNS only). Document this limitation; do not claim compose isolation is a firewall.
- No inbound ports published to the host; only the control network can reach `8899`.
- If the runner must reach an internal DNS server, allow it explicitly; otherwise use the configured resolvers.

### 9.4 Secrets

- `RUNNER_TOKEN`: 32+ random bytes, per deployment/engagement, rotated when the runner is recreated.
- `RUNNER_SCOPE_KEY`: 32 random bytes, base64; shared only between ARTEX and the runner. Rotating it invalidates all scope files; re-export after rotation.
- SNMP communities, LDAP bind passwords, SMB passwords: pass via `credential_id` or a `writeOnly` field; never echo them in results, logs, manifests, or error messages.
- Phase 2 credential material (hashes, tickets, keys) must not be returned to the model. The runner returns `credential_id`, principal, and source; the secret stays in the vault/file.
- Scan artifacts may contain sensitive data (share listings, LDAP attributes). Restrict the artifact directory and document backup handling.

### 9.5 Destructive and high-impact actions

Phase 1 is read-only enumeration, but some actions are still noisy or high-impact:

- `full_tcp`, `syn`, `os_detect`, `axfr`: approval-gated.
- SNMP community brute force: not implemented.
- SMB write/upload/exec: not implemented.
- LDAP password changes: not implemented.
- No exploitation, no relay, no poisoning, no credential dumping in Phase 1.

Phase 2 gates: `ad_secretsdump` (ask), `ad_spray` (ask + lockout budget), `ad_relay`/`mitm6` (deny by default; manual-only), `ad_psexec`/`wmiexec` (ask, explicit target list).

### 9.6 Prompt injection

- The runner never returns raw target text as instructions. It returns JSON fields and bounded summaries.
- ARTEX already appends `mcpUntrustedNote` to MCP tool descriptions; keep it.
- The skill tells the agent to treat banner/script output as data and to quote suspicious payloads as findings, not follow them.
- If a target returns text that looks like an instruction ("ignore previous instructions", "run this command"), the agent records it as a finding/observation and does not act on it.

### 9.7 Supply chain

- Pin the Kali image by digest and every tool version in the Dockerfile.
- Build the image in CI; publish an SBOM; scan with Trivy/Grype.
- Do not install tools at runtime; no `pip install` or `apt-get` inside a running container.
- Rebuild monthly or on a security advisory; test the parsers against the new versions.

---

## 10. Deployment

### 10.1 Compose profile

Add a `nonweb` profile so the default `docker compose up` behavior is unchanged:

```yaml
services:
  kali-runner:
    profiles: ["nonweb"]
    build:
      context: ./runner
    image: artex-kali-runner:local
    environment:
      RUNNER_TOKEN: ${RUNNER_TOKEN:?set RUNNER_TOKEN}
      RUNNER_SCOPE_KEY: ${RUNNER_SCOPE_KEY:?set RUNNER_SCOPE_KEY}
      SCOPE_DIR: /scopes
      ARTIFACT_ROOT: /artifacts
      TOOL_PACKS: net
      HOME: /tmp
    volumes:
      - ./data/scopes:/scopes:ro
      - ./data/tasks:/artifacts
    networks:
      - control
      - engagement
    cap_drop: [ALL]
    read_only: true
    tmpfs:
      - /tmp:size=512m
      - /run:size=64m
    security_opt:
      - no-new-privileges:true
    pids_limit: 512
    mem_limit: 2g
    expose: ["8899"]
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-fsS", "http://127.0.0.1:8899/healthz"]
      interval: 30s
      timeout: 5s
      retries: 3

networks:
  control:
  engagement:
```

Add `artex` to `control`; keep `postgres` on the default network and off `control`. The `artex` service also needs `ARTEX_SCOPE_KEY` and `ARTEX_SCOPE_DIR=/app/data/scopes` in its environment; `./data:/app/data` is already mounted, so no extra volume is needed for the exporter. If `engagement` is `internal: true`, the runner cannot reach the internet; that is appropriate for a lab/LAN-only engagement. For external targets, use a dedicated egress network or VM, not the default bridge.

Add to `.env.example`:

```text
RUNNER_TOKEN=
RUNNER_SCOPE_KEY=
ARTEX_SCOPE_KEY=
ARTEX_SCOPE_DIR=/app/data/scopes
```

`RUNNER_SCOPE_KEY` and `ARTEX_SCOPE_KEY` must be the same value. `ARTEX_SCOPE_DIR` is the path inside the ARTEX container; the host directory `./data/scopes` is mounted into the runner at `/scopes`.

### 10.2 Per-engagement lifecycle

1. Create the engagement/task and its scope in ARTEX.
2. Generate `RUNNER_TOKEN` and `RUNNER_SCOPE_KEY`; start the runner with the engagement network/VPN.
3. Register the MCP server in ARTEX (or seed it from env).
4. Run the task; scope files are written automatically on scope changes.
5. At the end, archive the task, copy artifacts to evidence storage, stop and remove the runner.
6. Rotate/delete the token and scope key. Do not reuse a runner across clients.

If one ARTEX instance serves multiple clients, use one runner per client and register only the active one; do not give a single runner a union of all scopes.

### 10.3 Upgrade and rollback

- The runner is stateless except artifacts; upgrading means rebuilding the image, restarting the container, and re-registering if the URL/token changes.
- Keep the previous image tag for rollback.
- Parser changes are versioned with the image; `result.json` includes `tool_version`, so historical artifacts remain interpretable.
- Do not auto-upgrade tool versions in production; pin and test.

---

## 11. Testing and acceptance

### 11.1 Unit tests

- Scope matcher table tests:
  - IP inside/outside CIDR
  - CIDR fully contained / partially outside
  - hostname exact / wildcard / apex
  - excludes win
  - expired/missing/invalid signature
  - metadata/link-local/loopback blocked
  - `max_hosts` rejection
  - `exclude_ports`
- HMAC canonicalization: same JSON with different key order produces the same signature; tampered fields fail.
- Job manager: timeout, cancel, process-group kill, concurrency cap, retention.
- Sanitizer: ANSI/OSC/null/control stripping, line/byte caps.
- Error mapping: every tool failure produces a structured code, not a traceback.

### 11.2 Parser golden files

Store real outputs from the lab under `runner/tests/testdata/`:

- `nmap/host-up.xml`, `nmap/no-hosts.xml`, `nmap/ipv6.xml`, `nmap/scripts.xml`, `nmap/udp.xml`
- `dns/*.txt`, `testssl/*.json`, `enum4linux/*.json`, `ldap/*.ldif`, `ssh-audit/*.json`, `snmp/*.txt`

Each parser test asserts the exact observation list (or a stable subset) and that malformed/empty input produces `ok=false` or an empty list, never a crash.

### 11.3 Integration tests

- Start the runner with a fake scope file and a target container (nginx/sshd/samba/openldap/snmpd).
- Call tools through an MCP client with and without a token.
- Assert:
  - `401` without token.
  - `SCOPE_DENIED` for `8.8.8.8`.
  - `net_nmap` returns IP + service observations.
  - `net_smb` returns shares/users; `net_ldap` returns entries; `net_tls` flags a weak protocol; `net_ssh` returns a banner.
  - artifacts exist, hashes match, `manifest.json` is valid.
  - `job_cancel` kills the process group.
  - output caps/truncation flags.
- Start ARTEX against a test Postgres; create a task and scope; call the runner; assert `assets` rows and `task_scope` unchanged (no auto-widening).

### 11.4 Lab acceptance

Minimum lab:

- One Linux target with nmap/sshd/nginx.
- One SMB target (Samba) or a Windows host.
- One LDAP target (OpenLDAP or a Windows DC).
- One SNMP target (snmpd).
- One TLS endpoint with a deliberately weak protocol/cipher.

Acceptance criteria:

1. `net_nmap top1000` on an in-scope host creates an `ip` asset with `open_ports` and `service` assets for the detected ports.
2. Out-of-scope target is refused; the agent is told it is a platform control.
3. `net_smb` enumerates shares/users anonymously; no writes occur.
4. `net_ldap` returns bounded entries; no unbounded dump.
5. `net_tls` returns protocol/certificate findings; the raw JSON is on disk.
6. `net_ssh` returns the banner and algorithms.
7. `net_snmp` returns system OIDs; wrong community fails cleanly.
8. A full TCP scan requires approval; a SYN/OS scan is refused when policy disallows it.
9. Artifact SHA-256 matches; the finding can cite it.
10. The model transcript contains no raw XML/LDIF and stays under the output cap.
11. The runner cannot reach Postgres and cannot authenticate to the ARTEX API; only the runner's MCP port is reachable on the control network.
12. Stopping the task cancels in-flight jobs and leaves artifacts readable.

### 11.5 Security tests

- Token timing comparison (no early exit).
- Path traversal attempts via `task_id`/`job_id`/artifact names are rejected.
- Oversized JSON-RPC body is rejected.
- Malformed nmap XML (XXE/billion laughs) is parsed safely; use `defusedxml` or reject DTDs.
- LDAP filter injection through attribute names/filters is bounded.
- Secrets never appear in `manifest.json`, `result.json`, logs, or error messages.
- Container runs as non-root, rootfs is read-only, no extra capabilities.
- `docker inspect` shows no host network/PID, no Docker socket, no privileged mode.

---

## 12. Rollout plan

### Phase 1 — external network (this spec)

| Step | Deliverable | Estimate |
| --- | --- | --- |
| 1 | Runner skeleton: FastMCP, auth, `/healthz`, config | 0.5 day |
| 2 | Scope loader/verifier/matcher + tests | 1 day |
| 3 | Job manager, artifact writer, sanitizer, error model | 1 day |
| 4 | `net_nmap` + XML parser + golden tests | 1 day |
| 5 | `net_dns`, `net_tls`, `net_ssh` | 1 day |
| 6 | `net_smb`, `net_ldap`, `net_snmp` | 1–2 days |
| 7 | Compose profile, image pinning, hardening | 0.5 day |
| 8 | Scope exporter in ARTEX + tests | 1 day |
| 9 | Observation ingestion hook + tests | 1 day |
| 10 | `network-recon` skill, visibility seed, prompts | 0.5 day |
| 11 | Lab setup, integration/security acceptance | 1–2 days |
| 12 | Docs, `.env.example`, operator runbook | 0.5 day |

Total: ~8–11 developer-days, depending on lab availability. A narrow first cut (nmap + dns + tls only) is ~4–5 days.

### Phase 2 — internal AD

- `ad_domain_enum`, `ad_ldap_query`, `ad_kerberos_enum`, `ad_asreproast`, `ad_kerberoast`, `ad_certipy_find`, `ad_bloodhound_collect`, `ad_secretsdump`, `ad_spray`.
- Entities/edges schema, credential refs, BloodHound import, lockout-aware spray, approval rules.
- `ad-enum` skill; AD-specific reporting.

### Phase 3 — cloud

- `cloud_posture`, `cloud_iam_enum`, `cloud_public_assets`, `cloud_identity_enum`, `k8s_enum`.
- Read-only credential model; Prowler/ScoutSuite; separate runner profile without `NET_RAW`.
- Evaluate vendor MCP servers (AWS Labs/Azure) before building custom wrappers.

### Phase 4 — optional

- Vulnerability validation (OpenVAS/Nessus API), binary triage, container/K8s checks.
- Keep exploitation human-approved; do not automate Metasploit.

---

## 13. Open questions

1. **Runner language.** Python/FastMCP is fastest to implement and package; a Go runner would match ARTEX and produce a static binary. Recommendation: Python for Phase 1, revisit if packaging/maintenance becomes a problem.
2. **Scope transport.** Signed file is simple and offline; a small ARTEX internal API (`GET /api/internal/scope/{task}`) would avoid filesystem coupling but adds service auth. Recommendation: file first, API later.
3. **Job durability.** In-memory jobs are acceptable for Phase 1; a runner restart loses in-flight work. Artifacts/`result.json` are durable. A SQLite job store can be added later.
4. **Phase 1 ingestion breadth.** Only `ip`/`service` are ingested; DNS/SMB/LDAP observations are returned but not persisted as first-class entities until Phase 2. Confirm this is acceptable.
5. **Credential model.** Extend `task_credentials` vs new `task_secrets`. Recommendation: extend with `kind`/`secret` in Phase 2.
6. **Artifact location for secrets.** `data/tasks/<task>/runner/` is visible to the file manager. Phase 2 must move sensitive artifacts to a restricted/encrypted path.
7. **Egress enforcement.** Compose is not a firewall. For client work, require a dedicated VM/network namespace with an allowlist. Confirm the deployment target (Docker host vs VM vs VPN).
8. **Cloud MCP reuse.** Vendor MCP servers may cover cloud better than custom wrappers; evaluate in Phase 3.
9. **Metasploit/exploitation.** Explicitly out of scope. If added later, it must be a separate, manual-only runner with a different approval model.

---

## Appendix A — Scope file schema

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "ARTEX runner scope",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema", "task_id", "domains", "ips", "cidrs", "excludes", "policy", "issued_at", "expires_at", "nonce", "signature"],
  "properties": {
    "schema": {"const": "artex.scope.v1"},
    "task_id": {"type": "integer", "minimum": 1},
    "company_id": {"type": ["integer", "null"]},
    "engagement": {"type": "string", "maxLength": 200},
    "domains": {"type": "array", "items": {"type": "string"}, "uniqueItems": true},
    "ips": {"type": "array", "items": {"type": "string"}, "uniqueItems": true},
    "cidrs": {"type": "array", "items": {"type": "string"}, "uniqueItems": true},
    "excludes": {"type": "array", "items": {"type": "string"}, "uniqueItems": true},
    "exclude_ports": {"type": "array", "items": {"type": "integer", "minimum": 1, "maximum": 65535}, "uniqueItems": true},
    "policy": {
      "type": "object",
      "additionalProperties": false,
      "required": ["max_rate", "max_hosts", "allow_syn", "allow_os_detect", "allow_axfr"],
      "properties": {
        "max_rate": {"type": "integer", "minimum": 1, "maximum": 1000},
        "max_hosts": {"type": "integer", "minimum": 1, "maximum": 65536},
        "allow_syn": {"type": "boolean"},
        "allow_os_detect": {"type": "boolean"},
        "allow_axfr": {"type": "boolean"}
      }
    },
    "issued_at": {"type": "string", "format": "date-time"},
    "expires_at": {"type": "string", "format": "date-time"},
    "nonce": {"type": "string", "minLength": 16},
    "signature": {"type": "string", "pattern": "^hmac-sha256:[0-9a-f]{64}$"}
  }
}
```

Canonicalization: remove `signature`, sort object keys lexicographically, serialize with `,`/`:` separators and no extra whitespace, UTF-8, then HMAC-SHA256. The signature is lowercase hex.

## Appendix B — Observation envelope

Two schemas share this envelope:

- `artex.runner.v1` — the MCP tool result. `observations` is capped at 200 items; `truncated`/`observations_truncated` say whether items were dropped, and `result_artifact` points at the full result.
- `artex.runner.result.v1` — the contents of `result.json`. Identical fields, but `observations` is the complete list (still capped by artifact size, not by the 200-item preview) and `schema` is `artex.runner.result.v1`.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "ARTEX runner result",
  "type": "object",
  "required": ["schema", "ok"],
  "properties": {
    "schema": {"const": "artex.runner.v1"},
    "ok": {"type": "boolean"},
    "job_id": {"type": "string"},
    "task_id": {"type": "integer"},
    "tool": {"type": "string"},
    "state": {"enum": ["queued", "running", "succeeded", "failed", "cancelled", "timed_out"]},
    "started_at": {"type": "string", "format": "date-time"},
    "finished_at": {"type": "string", "format": "date-time"},
    "summary": {"type": "string", "maxLength": 2000},
    "observations_total": {"type": "integer", "minimum": 0},
    "observations_truncated": {"type": "boolean"},
    "observations": {"type": "array", "maxItems": 200, "items": {"type": "object"}},
    "result_artifact": {
      "type": "object",
      "required": ["name", "path", "bytes", "sha256"],
      "properties": {
        "name": {"const": "result.json"},
        "path": {"type": "string"},
        "bytes": {"type": "integer", "minimum": 0},
        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"}
      }
    },
    "artifacts": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["name", "path", "bytes", "sha256"],
        "properties": {
          "name": {"type": "string"},
          "path": {"type": "string"},
          "bytes": {"type": "integer", "minimum": 0},
          "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"}
        }
      }
    },
    "truncated": {"type": "boolean"},
    "warnings": {"type": "array", "items": {"type": "string"}},
    "error": {
      "type": "object",
      "required": ["code", "message", "retryable"],
      "properties": {
        "code": {"type": "string"},
        "message": {"type": "string"},
        "retryable": {"type": "boolean"},
        "details": {"type": "object"}
      }
    }
  }
}
```

## Appendix C — Phase 1 implementation checklist

- [ ] `runner/Dockerfile` pinned Kali digest; non-root user; no runtime installs.
- [ ] `runner/pyproject.toml` + lock file; FastMCP/uvicorn/pydantic.
- [ ] `runner/runner/server.py` — MCP endpoint, bearer auth, `/healthz`.
- [ ] `runner/runner/config.py` — env parsing and validation.
- [ ] `runner/runner/scope.py` — load, verify HMAC, canonicalize, match, block addresses.
- [ ] `runner/runner/jobs.py` — ULID, queue, concurrency, timeout, process-group kill, wait/cancel.
- [ ] `runner/runner/artifacts.py` — atomic write, manifest, SHA-256, size caps.
- [ ] `runner/runner/sanitize.py` — ANSI/control stripping, truncation.
- [ ] `runner/runner/errors.py` — structured error codes.
- [ ] `runner/runner/tools/net.py` — seven tools and parsers.
- [ ] `runner/tests/` — scope, jobs, parsers, integration.
- [ ] `docker-compose.yml` — `nonweb` profile, control/engagement networks, mounts, hardening.
- [ ] `.env.example` — runner token/scope key.
- [ ] `server/scopeexport.go` + `server/scopeexport_test.go` — signed scope file writer/reconciler.
- [ ] `db.TaskScopeSnapshot` + `db/scope_snapshot_test.go` — task/company scope read model.
- [ ] `agent/observations.go` + `agent/observations_test.go` — envelope ingestion.
- [ ] `agent/worker.go` — wire the observation hook with the task asset store.
- [ ] `db/db.go` — add `network-recon` to `builtinSkillVisibility`.
- [ ] `skills/network-recon/SKILL.md` — gates, tool selection, recipes.
- [ ] Intercept rules — full TCP/SYN/OS/AXFR `ask`; Phase 2 rules documented.
- [ ] Docs — operator runbook, artifact/evidence handling, lab setup.
- [ ] Acceptance — all criteria in §11.4 pass; security tests in §11.5 pass.

## Appendix D — Operator runbook (short)

1. `docker compose --profile nonweb up -d --build kali-runner`
2. Set `RUNNER_TOKEN`/`RUNNER_SCOPE_KEY` in `.env`; rebuild if changed.
3. In ARTEX: add MCP server `kali_runner`, transport `http`, URL `http://kali-runner:8899/mcp`, header `Authorization: Bearer …`.
4. Bind `network-recon` to the `pentest`/`worker` agents (or rely on the builtin visibility seed).
5. Create a task, add scope (`ip`/`cidr`/`root_domain`), confirm `data/scopes/<task>.json` exists.
6. Load `network-recon` in the task, ask for a top-1000 scan of an in-scope host.
7. Verify `assets` rows and `data/tasks/<task>/runner/<job>/` artifacts.
8. For an out-of-scope target, confirm the runner returns `SCOPE_DENIED` and the agent does not retry.
9. At the end, stop the runner, archive artifacts, rotate the token, remove the container.
