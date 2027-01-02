# DataShield

> Discover Everything. Understand Every Risk. Protect Every Data Asset.

Hybrid enterprise data and AI security platform, built in two tracks on one architecture:

1. **AI exposure on devices:** which AI tools and MCP servers on a laptop can reach which folders,
   and which credentials and confidential files sit in them.
2. **Company data in the cloud:** AWS settings that expose data, and who can reach it (S3 and IAM
   first, plus RDS, KMS and CloudTrail).

## Index

- [Status](#status)
- [How it works](#how-it-works)
- [Quick start](#quick-start)
- [Connect a Mac](#connect-a-mac)
- [Connect an AWS account](#connect-an-aws-account)
- [What it finds](#what-it-finds)
- [What leaves your computer](#what-leaves-your-computer)
- [Tenant isolation](#tenant-isolation)
- [Development](#development)
- [Repository layout](#repository-layout)
- [Documentation](#documentation)

## Status

Early development. "Built" means the code is merged. The last column says whether
it has also run for real, outside CI and the made-up test data. The [roadmap](docs/roadmap.md)
has the detail.

| Area | State | Run for real |
|---|---|---|
| API: sign-in, organizations, roles, tenant isolation, audit log | Built | Yes, on a Mac |
| Device agent: enroll, heartbeats, AI tool discovery, secret scan | Built | Yes, on a Mac |
| Cards, ID documents, PDF/Word/Excel, photos | Built | No |
| On-device AI checks (Apple's model, needs macOS 26) | Built and compiled, answers not checked yet | No |
| MCP proxy: log, redact or block secrets in AI tool calls | Built | Yes, on a Mac |
| Dashboard: overview, AI access map, findings, devices, AI activity | Built | Partly |
| Fixes: guided steps, fix queue, verified by the next scan | Built | No |
| AWS scanner, effective access for S3, scheduled scans, Cloud pages | Built | No, simulated account only |
| `make up` local stack | Built | No, not yet run end to end |
| Agent as a background service, Mac installer | Built, unsigned | No |
| Windows and Linux agents | Built, unsigned | Linux test scan passes; Windows in CI only |
| Wider DLP, cloud content scanning, customer-hosted data plane | Not started | |

## How it works

```mermaid
flowchart LR
  agent["Device agent and MCP proxy<br/>(on each laptop, Go)"] -->|findings and events| api["Control plane API<br/>(FastAPI)"]
  ui["Dashboard<br/>(Next.js)"] --> api
  api --> db[("PostgreSQL<br/>row-level security")]
  worker["AWS scan worker"] --> db
  worker -->|read only| aws[("Your AWS account")]
```

## Quick start

Needs Docker Desktop (macOS, Windows) or Docker Engine with the Compose plugin (Linux).

```bash
cp .env.example .env    # dev-only placeholder values; make up refuses to start without it
make up                 # builds and starts everything, waits until it answers
```

Open **http://localhost:3000** and sign in with the demo login:
`owner@synthetic.example` / `synthetic-demo-password`. `analyst@` and `viewer@synthetic.example`
use the same password. These are made-up accounts for local development only.

The demo organization starts with no devices or cloud accounts. Add them with the next two
sections.

| Command | What it does |
|---|---|
| `make doctor` | Checks Docker, Compose, `.env` and ports 3000, 8000, 5432 and 6379, and says what to fix |
| `make logs` | Follows every service's logs (`make logs s=backend` for one) |
| `make down` | Stops the stack and keeps the data |
| `make reset` | Stops the stack and deletes the local database, after asking |
| `make seed` | Loads the demo organization again |

Every port binds to 127.0.0.1 only. API docs are at http://localhost:8000/v1/docs. Code changes
reload by themselves.

## Connect a Mac

1. In the dashboard, as an owner or admin, open **Devices** and choose **Add device**. Copy the
   one-time token.
2. Build and enroll the agent (Intel Macs use the `-amd64` file):

```bash
cd data-plane/agent
make build-macos
./dist/datashield-agent-darwin-arm64 enroll --server http://localhost:8000 --token <token>
./dist/datashield-agent-darwin-arm64 scan --dry-run   # shows counts, sends nothing
./dist/datashield-agent-darwin-arm64 scan             # uploads the findings
```

3. To keep it scanning every 6 hours, run `service install` with the same program. Put it in a
   lasting place first.

| Command | What it does |
|---|---|
| `discover` | Lists the AI tools and the folders they can reach. Sends nothing |
| `scan` | Scans those folders and uploads the result |
| `status` | Shows whether the server accepts this device |
| `service install` | Starts the agent at login |
| `mcp install --tool <tool> --all` | Routes the tool's local MCP servers through the proxy |
| `fix list` | Lists the fixes for this computer's AI tool settings |

The proxy only logs by default; `redact` and `block` are settings. See the
[agent guide](data-plane/agent/README.md) for every option, including Windows and Linux.

## Connect an AWS account

1. Set `AWS_SCANNER_PRINCIPAL_ARN` in `.env` to the ARN of the identity DataShield scans with.
   The placeholder value makes the first scan fail.
2. Start with that AWS profile: `AWS_PROFILE=scanner make up`.
3. On the **Cloud** page, choose **Connect AWS account**, create the read-only role from the policy
   or CloudFormation template shown, paste its ARN, then **Verify** and **Scan now**.

Never put AWS keys in `.env`. When `~/.aws` exists, `make up` mounts it read-only into the API and
the scan worker. With SSO, run `aws sso login` on your computer when the login expires. Without
`make`, add `-f docker-compose.aws.yml` to your `docker compose` command.

## What it finds

**Secrets and sensitive files** in the folders AI tools can reach: API keys, passwords, private
keys, card numbers, Aadhaar, PAN and passport numbers.

**AI tool risks** (Claude Desktop, Cursor, Claude Code):

| Rule | Risk |
|---|---|
| AI-001 | Secret reachable by an AI tool |
| AI-002 | AI tool can read your whole home folder |
| AI-003 | AI tool can change a folder that holds secrets |
| AI-004 | Secret reachable by an AI tool that can send data out |
| AI-005 | Secret sent to an AI tool that can send data out |
| AI-006 | Secret blocked before reaching an AI tool |

**AWS risks:** 19 rules across S3, IAM, RDS, KMS and CloudTrail.

## What leaves your computer

- **Never sent:** secret values, the lines they are on, file contents, and the arguments,
  environment variables, headers or URL paths in AI tool settings.
- **Sent:** AI tool and server names, the program or host each server runs, **real folder and file
  paths** (which can include your user name and project names), line numbers, rule ids, severity
  and a keyed fingerprint of each secret.
- Explanations use built-in wording. If you set `EXPLAIN_PROVIDER=anthropic`, a hosted model
  receives finding details only, never file text, values, file names or paths.
- The AWS scanner is read-only. DataShield never changes your AWS account.

## Tenant isolation

Details in the [security model](docs/security-model.md).

1. The API connects as `datashield_app`: not a superuser, and it cannot bypass row-level security.
2. Each request is one transaction. After checking the token and the caller's membership, the
   server sets the current user and organization for that transaction only.
3. Row-level security policies on every tenant table filter on those settings. An organization id
   from the client is only a request; non-members get `404`.
4. `audit_logs` is append-only.

## Development

Without Docker you need PostgreSQL 16 with a superuser matching `.env`, and optionally Redis.

```bash
cd backend && pip install -e ".[dev]" && cd ..
make backend-dev                          # migrate and run the API with autoreload
make cloud-worker                         # run the AWS scan worker (also deletes old MCP events)
make test                                 # backend tests, real PostgreSQL
make lint                                 # Ruff and Bandit
cd data-plane/agent && make test          # agent tests
cd ../../frontend && npm ci && npm test   # dashboard tests
```

CI runs the backend, local stack, dashboard and agent checks (macOS, Linux, Windows) on every pull
request and on pushes to `main` and `develop`.

## Repository layout

| Path | What it holds |
|---|---|
| `backend/` | Control plane API, risk rules, AWS scanner |
| `frontend/` | Dashboard ([guide](frontend/README.md)) |
| `data-plane/agent/` | Device agent and MCP proxy ([guide](data-plane/agent/README.md)) |
| `synthetic-environment/` | Made-up Mac home folder and AWS account for tests |
| `infrastructure/` | Dockerfiles; AWS and Terraform are placeholders |
| `docs/` | Design, contracts and product documents |
| `scripts/` | Local stack checks |
| `workers/`, `ml/` | Placeholders for later phases |
| `.github/workflows/` | CI |

## Documentation

**Start here**

- [System design and bottlenecks](docs/product/system-design-and-bottlenecks.md)
- [Run DataShield on your Mac](docs/product/system-design-and-bottlenecks.md#run-datashield-on-your-mac-m6-check)
- [Two-track architecture](docs/product/architecture-two-tracks.md)
- [Development roadmap](docs/roadmap.md)
- [Security model](docs/security-model.md)

**Features and contracts**

- [AI device exposure](docs/product/features/ai-device-exposure.md)
- [Cloud discovery](docs/product/features/cloud-discovery.md) and [AWS scanner v1](docs/product/features/aws-scanner-v1.md)
- [Wave 2](docs/product/features/wave-2-contract.md) and [wave 3](docs/product/features/wave-3-contract.md)
- [Device findings upload](docs/contracts/device-findings-v1.md) and [MCP events upload](docs/contracts/device-mcp-events-v1.md)

**Background**

- [Technical blueprint](docs/product/technical-blueprint.md)
- [Product decisions and chat summary](docs/product/chat-summary.md)
