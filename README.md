# DataShield

> Discover Everything. Understand Every Risk. Protect Every Data Asset.

Hybrid enterprise data & AI security platform, built in two tracks on one architecture:

1. **AI exposure on devices (first):** which AI tools and MCP servers on a laptop can reach which
   folders, and which credentials and confidential files sit in them.
2. **Company data (next):** sensitive data in clouds and data stores (AWS S3 and IAM first) and who
   or what can reach it, including AI agents with cloud roles.

SaaS control plane + collectors (a device agent first, cloud scanners next). See
[`docs/product/architecture-two-tracks.md`](docs/product/architecture-two-tracks.md); this repo is
built milestone by milestone.

## Status: Sprint 1, Milestone 1 (backend foundation)

| Sprint 1 item | State |
|---|---|
| Monorepo structure | done |
| FastAPI backend + `/health`, `/v1/health` | done, tested |
| PostgreSQL + Alembic (clean-DB upgrade/downgrade/upgrade verified) | done, tested |
| Org / user / membership / audit models | done |
| Auth foundation (Argon2id + short-lived JWT) | done, tested |
| Org-scoped authorization + roles + **PostgreSQL RLS** | done, tested |
| Synthetic seed data (`is_synthetic` flag in the data layer) | done |
| CI (ruff, bandit, pytest on real Postgres) | done; passing on GitHub |
| Docker Compose / Dockerfiles, `make up` (full stack with dashboard, cloud worker, demo seed) | written; compose config checked in CI (`scripts/dev-check.sh`); **not yet run end to end** (authored where Docker was unavailable) |
| Device enrollment, device login, shared exposure tables (M1 backend) | done, tested |
| macOS device agent: enroll, Keychain key, heartbeats, LaunchAgent (M2, `data-plane/agent`) | done, tested; builds unsigned |
| Dashboard: login, organization switcher, Devices page (`frontend/`) | done, tested |
| AI tool discovery for Claude Desktop, Cursor, Claude Code, including Cursor's opened folders (M3) | done, tested |
| Secret scanner, 10 rule types, fingerprints only (M4) | done, tested |
| Findings upload API and token replay protection (M5 backend) | done, tested |
| Fake Mac home folder with planted fake secrets (M6 fixtures, `synthetic-environment/device`) | done, tested |
| Agent `discover` and `scan` commands, scan every 6 hours, findings uploader (M5 agent) | done, tested |
| "What your AI can reach" pages and their read API (M5) | done, tested |
| AI risk rules AI-001 to AI-004, run after each upload, shown as Risks on the device page | done, tested |
| End-to-end run on the fake home folder | 30 of 30 secrets and documents, 9 of 9 folders, no false alarms |
| Validation on a real test Mac (M6) | **next** |

## Run it locally

Needs Docker Desktop (macOS, Windows) or Docker Engine with the Compose plugin (Linux).

```bash
cp .env.example .env          # dev-only placeholder values; make up refuses to start without it
make up                       # builds and starts everything, waits until it answers
```

Then open **http://localhost:3000** and sign in with the demo login that `make up` prints
(`owner@synthetic.example` / `synthetic-demo-password`, a labeled SYNTHETIC organization).

`make up` starts PostgreSQL, Redis, the API (migrations first), the AWS scan worker and the
dashboard, waits for the API's health check and the dashboard to answer, then loads the demo
organization. Every port binds to 127.0.0.1 only: dashboard 3000, API 8000 (docs at
http://localhost:8000/v1/docs), PostgreSQL 5432, Redis 6379. Code changes reload by themselves.

| Command | What it does |
|---|---|
| `make doctor` | Checks Docker, Compose, `.env` (and settings it lacks) and ports 3000/8000/5432/6379; prints exactly what to fix. |
| `make logs` | Follows every service's logs (`make logs s=backend` for one). |
| `make down` | Stops the stack and keeps the data. |
| `make reset` | Stops the stack and deletes the local database, after a y/N question. |
| `make seed` | Loads the demo organization again (idempotent). |

**AWS scans.** The cloud worker uses your own AWS profile, read-only and never copied: when
`~/.aws` exists, `make up` adds `docker-compose.aws.yml`, which mounts it read-only into the
worker and the API (its Verify button assumes the role), and passes `AWS_PROFILE` and `AWS_REGION` from your shell
(`AWS_PROFILE=scanner make up`). Never put AWS keys in `.env`. With SSO, run `aws sso login` on
your computer when the login expires. Compose can't mount a folder only if it exists, which is
why this is a separate file; by hand:
`docker compose -f docker-compose.yml -f docker-compose.aws.yml up -d`. Your own
`docker-compose.override.yml`, if you make one, is added too.

Without Docker (needs local PostgreSQL 16 with a superuser matching `.env`, and optionally Redis):

```bash
cd backend && pip install -e ".[dev]"
cd ..
make backend-dev              # migrate + run API with autoreload
make test                     # 141 backend tests, real PostgreSQL
cd data-plane/agent && make test   # Go agent tests
cd frontend && npm ci && npm test  # dashboard tests
make lint
```

Demo logins (synthetic, dev-only): `owner@` / `analyst@` / `viewer@synthetic.example`,
password `synthetic-demo-password`.

## How tenant isolation works (read `docs/security-model.md`)

1. The API connects as `datashield_app`: not a superuser, **no BYPASSRLS**.
2. Each request is one transaction. After verifying the JWT and the caller's **membership**, the
   server sets `app.current_user_id` / `app.current_org_id` with `set_config(..., is_local => true)`.
3. RLS policies on every tenant table filter on those settings. A client-supplied org id is only a
   *request*; non-members get `404`.
4. `audit_logs` is append-only (trigger + no UPDATE/DELETE grants).

## Documentation

- [System design and bottlenecks: the full design doc, with M1/M2 designs and diagrams](docs/product/system-design-and-bottlenecks.md)
- [Run DataShield on your Mac (backend, dashboard, agent) and the M6 check](docs/product/system-design-and-bottlenecks.md#run-datashield-on-your-mac-m6-check)
- [Two-track architecture (current direction)](docs/product/architecture-two-tracks.md)
- [AI device exposure feature specification (MVP)](docs/product/features/ai-device-exposure.md)
- [Technical implementation blueprint](docs/product/technical-blueprint.md)
- [Cloud discovery feature specification](docs/product/features/cloud-discovery.md)
- [Product decisions and chat summary](docs/product/chat-summary.md)
- [Security model](docs/security-model.md)
- [Development roadmap](docs/roadmap.md)

## Layout

`backend/` control-plane API · `frontend/` (dashboard) · `data-plane/` (device agent in `data-plane/agent`) · `workers/`, `ml/` (later phases) ·
`infrastructure/` · `synthetic-environment/` · `docs/` · `.github/workflows/`
