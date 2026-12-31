<p align="center">
  <img src="./readme_asset/banner.png" alt="Project banner" width="100%" />
</p>

<p align="center">
  <strong>The Open Home For You’re Sites | In Open Source We Trust</strong>
</p>

<p align="center">
  <a href="#features">Features</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#getting-started">Getting Started</a> ·
  <a href="#documentation">Documentation</a> ·
  <a href="#roadmap">Roadmap</a> ·
  <a href="#contributing">Contributing</a>
</p>

<p align="center">
  <a href="https://github.com/netgoat-xyz/netgoat">
    <img src="https://img.shields.io/github/stars/netgoat-xyz/netgoat?style=flat-square&color=292D32" />
  </a>
  <a href="https://github.com/netgoat-xyz/netgoat/blob/main/LICENSE">
    <img src="https://img.shields.io/github/license/netgoat-xyz/netgoat?style=flat-square&color=292D32" />
  </a>
</p>

The NetGoat CAS API is the Central Administrative Service JSON API used by the
NetGoat UI. It stores cluster identity, registered instances, join tokens,
UI-managed configuration, deployment records, and an audit log in a single
JSON state file. It exposes administrative JSON endpoints only: it does not
connect to agents, telemetry, or the stream server, and it has no dashboard or
CLI.

## Features

- **File-backed cluster state.** Cluster ID and fingerprint, instances, join
  tokens, config, deployments, and audit entries live in one JSON file with
  owner-only permissions and atomic writes.
- **Cluster-bound instance joins.** One-time join tokens are paired with the
  cluster fingerprint; a token alone is never enough to join.
- **Shown-once secrets.** Join token plaintext (`ngj_...`) and the returned
  agent key (`nga_...`) are shown once; only hashes and hints are stored.
- **Fail-closed API authentication.** Every `/api/*` route except
  `POST /api/join` requires a validated bearer key compared in constant time.
- **Strict CORS allowlist.** Optional browser origins must be exact
  `http(s)` origins; wildcards and origins with paths, queries, or fragments
  are rejected.
- **Atomic, bounded persistence.** State is written to a temporary file,
  fsynced, and renamed; failed writes roll back the in-memory mutation. The
  state file is capped at 4 MiB and audit entries at 5,000.
- **Join-token lifecycle.** Tokens carry a name hint and 1–168 hour TTL
  (default 24 hours), can be listed with `pending`/`used`/`expired`/`revoked`
  status, and can be revoked.
- **Deployment bookkeeping.** Deployment requests are validated and stored as
  `queued` records; there is no execution engine yet.
- **Hardened HTTP server.** JSON-only mutations, 1 MiB request cap, no-store
  responses, strict security headers, timeouts, and graceful shutdown.

## Architecture

### Data flow

```text
cas-admin / operators ──Authorization: Bearer CAS_API_KEY──▶ cas-api
                                                                 │
                                                     CAS_STATE_FILE (JSON, 0600)
                                                                 │ atomic temp+fsync+rename
                                                                 ▼
                                                   cluster / instances / tokens /
                                                   config / deployments / audit
```

The service is a single-package Go HTTP server. It has no database, no agent
connection, and no deployment worker.

### State file

The state file (`CAS_STATE_FILE`) has this shape:

```json
{
  "cluster": { "id": "...", "fingerprint": "...", "secret": "..." },
  "instances": [],
  "join_tokens": [],
  "config": {},
  "deployments": [],
  "audit": []
}
```

- Generated on first start (cluster ID and fingerprint) and written with mode
  `0600`.
- Writes are atomic: temporary file, `fsync`, rename. State files larger than
  4 MiB are rejected.
- Audit entries are capped at 5,000; the oldest entries are dropped first.
- Mutations clone the in-memory state before changing it and roll back if
  persistence fails, returning `500 state persistence failed`.

### HTTP surface

All responses are JSON with `Cache-Control: no-store`,
`X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`, and a strict CSP. JSON request bodies are capped
at 1 MiB and mutations require `application/json` (`415` otherwise, `400` for
invalid or trailing JSON).

CORS is enforced for browser requests: a disallowed `Origin` receives `403`,
preflight `OPTIONS` receives `204`, and responses carry `Vary: Origin`.

**Public**

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/health`, `/` | `{"status":"ok","service":"netgoat-cas-api","version":"1.1.0"}` |
| `POST` | `/api/join` | Claim a join token and register an instance |

**Authenticated (`Authorization: Bearer <CAS_API_KEY>`)**

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/api/overview` | Counts for instances, join tokens, and deployments |
| `GET` | `/api/cluster` | Public cluster block: `id`, `fingerprint`, `join_url` |
| `GET` | `/api/join-tokens` | List join tokens with status |
| `POST` | `/api/join-tokens` | Mint a one-time join token (`ngj_...`) and join command |
| `DELETE` | `/api/join-tokens/{id}` | Revoke a token (`404` when missing) |
| `GET` | `/api/instances` | List registered instances |
| `POST` | `/api/instances` | Rejected with `400`; join tokens are the registration path |
| `GET` | `/api/instances/{id}` | One instance |
| `PATCH` | `/api/instances/{id}` | Update `name` and/or `endpoint` |
| `GET` | `/api/config` | Read the UI-managed config object |
| `PUT` | `/api/config` | Replace the config object |
| `GET` | `/api/deployments` | List deployment records |
| `POST` | `/api/deployments` | Record a `queued` deployment (`202`) |
| `GET` | `/api/audit` | Read audit entries |

### Join flow and validation

`POST /api/join` requires `token` (or `join_token`), `name`, `endpoint`, and a
cluster `fingerprint` (or `cluster_fingerprint`) matching the stored cluster
fingerprint. Fingerprint comparison is case-insensitive and ignores spaces.
Endpoints must be valid `http`, `https`, or `mongodb` URLs with a host and no
embedded credentials. `node_fingerprint` is optional, up to 256 characters,
with no control characters.

Validation order:

1. Token is present and name/endpoint are valid.
2. Fingerprint is present and matches (`401 cluster fingerprint mismatch`).
3. Token exists (`401 invalid join token`).
4. Token is not revoked (`401 join token revoked`).
5. Token is not used (`409 join token already used`).
6. Token is not expired (`401 join token expired`).

On success the API returns `201` with the instance, a one-time `agent_key`
prefixed `nga_` (only a hash and hint are stored), the public cluster block, and
a warning that the key is shown once.

Minting a join token accepts `name_hint` and `ttl_hours` (1–168, default 24).
The response includes the plaintext token once, a ready-to-paste
`join_command`, and a shown-once warning. Stored tokens keep only `token_hash`
and `token_hint`.

`POST /api/deployments` validates the instance ID and version and stores the
record with status `queued`; it is bookkeeping only.

### HTTP hardening

The server sets `ReadHeaderTimeout` 10 s, `ReadTimeout` 30 s, `WriteTimeout`
30 s, `IdleTimeout` 90 s, and a 64 KiB header limit. Shutdown is graceful on
`SIGINT`/`SIGTERM`.

## Getting Started

### Requirements

- Go 1.27 or newer

### Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `CAS_ADDR` | `:8088` | Listen address |
| `CAS_STATE_FILE` | `./data/cas.json` (container: `/app/data/cas.json`) | JSON state file |
| `CAS_API_KEY` | required | Bearer key for every `/api/*` route except `POST /api/join` |
| `CAS_ALLOWED_ORIGINS` | empty | Comma-separated CORS allowlist of exact origins |
| `CAS_PUBLIC_URL` | derived from listen address | Public base URL used in join commands; trailing slash trimmed |

Startup validates `CAS_API_KEY`: it must be non-empty, at least 12 characters,
contain no whitespace, not look like a placeholder, and not be a single
repeated character. `CAS_ALLOWED_ORIGINS` entries must be valid `http(s)`
origins with no path, query, fragment, or wildcard; wildcards are rejected
because reflecting arbitrary origins would let any website drive the admin API
from a logged-in browser.

### Run locally

```bash
cd services/cas-api
CAS_API_KEY=local-development-key-1234 go run .
```

The API listens on `:8088` by default. `/health` is public for readiness
checks.

```bash
docker build -f services/cas-api/Dockerfile -t netgoat-cas-api .
```

In Compose the container runs read-only with a 16 MiB `/tmp` tmpfs, a 128 MiB
memory limit, `GOMEMLIMIT=128MiB`, and the `cas_data` volume holding the state
file. The image is a static Go binary on distroless static Debian 13 non-root.

### Failure modes

| Symptom | Cause |
| --- | --- |
| Exits at startup mentioning `CAS_API_KEY` | Key missing, shorter than 12 chars, contains whitespace, is a placeholder, or is a repeated character |
| Exits mentioning `CAS_ALLOWED_ORIGINS` | Wildcard, invalid origin, or origin with a path/query/fragment |
| `500 state persistence failed` | State directory unwritable or disk full; changes are rolled back |
| `401` on every `/api/*` | Missing or wrong bearer key (check `CAS_API_KEY` on both cas-api and cas-admin) |
| `403` with a browser `Origin` | Origin not in `CAS_ALLOWED_ORIGINS` |
| `400 cluster fingerprint is required` on join | Client omitted the cluster fingerprint; joins are never token-only |

### Verification

```bash
go test ./...
go vet ./...
```

## Documentation

- [CAS API service guide](../../apps/docs/content/docs/services/cas-api.mdx)
- [CAS admin panel guide](../../apps/docs/content/docs/services/cas-admin.mdx)
- [Environment template](.env.example) and [Dockerfile](Dockerfile)

## Roadmap

- Add a deployment execution worker once CAS is connected to an agent or
  control-plane transport; deployment records are currently queued bookkeeping
  only.
- Add richer audit filtering and join-token expiry cleanup.
- Explore optional storage backends beyond the single JSON state file.

## Contributing

Work on a branch, keep pull requests focused, and run `go test ./...` and
`go vet ./...` before requesting review. Never commit `.env`, `data/cas.json`,
real API keys, or cluster secrets.
