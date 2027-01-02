# Roadmap (planning estimate for a focused team; a solo developer should allow longer)

Updated 2 January 2027. Two tracks on one architecture: AI exposure on devices first,
company data next. See [docs/product/architecture-two-tracks.md](product/architecture-two-tracks.md).

"Built" means merged, with every CI check passing (server tests against real PostgreSQL,
the macOS agent, the dashboard). "Real test" says whether it has run outside CI and the
synthetic fixtures.

## Phases

| Phase | Track | Outcome | State |
|---|---|---|---|
| 1 | Shared | Repo, local infrastructure, foundation | Done |
| 2 | Shared | Core platform: orgs, auth, tenant isolation | Done |
| 3 | Device | AI device exposure MVP: macOS agent, AI tool discovery, reach map, secret scanning, "What your AI can reach" page ([spec](product/features/ai-device-exposure.md)) | Built. M6 run on a real Mac on Dec 30; one check left (a deleted test key shows as Resolved) |
| 4 | Shared | Risk engine and findings across sources | Built for devices (AI-001 to AI-006) and AWS (19 rules); one findings table for both |
| 5 | Company data | AWS S3 and IAM discovery with a hosted read-only scanner ([v1](product/features/aws-scanner-v1.md), [wave 2](product/features/wave-2-contract.md)) | Built, plus RDS, KMS, CloudTrail, scheduled scans and scan history. Not yet run on a real AWS account |
| 6 | Company data | Effective access analysis, including AI agents with cloud roles | Built for S3: bucket policies, permission boundaries, SCPs, KMS and role chains. Conditions not evaluated; AI agents with cloud roles not started |
| 7 | Both | Content classification beyond secrets; customer-hosted data plane; Windows and Linux agents | Devices: cards, ID documents, PDF/Word/Excel, photos and on-device AI labels built. Windows and Linux agents built, unsigned. Cloud content scanning and the customer-hosted data plane not started |
| 8 | Both | DLP and local MCP proxy (log, redact, block) | MCP proxy built and tested on a real Mac. Wider DLP not started |
| 9 | Both | Remediation workflows, hardening, validation | Fix-it workflows and easy setup built ([wave 3](product/features/wave-3-contract.md)). Hardening, signed installers and a security review not started |

## Components

| Component | Where | State | Real test |
|---|---|---|---|
| Control plane API: auth, orgs, tenant isolation, audit log | `backend/app` | Built | Yes, on a Mac |
| Device enrollment, device keys, heartbeats | `backend/app/devices`, agent `enroll`, `run` | Built | Yes |
| AI tool discovery: Claude Desktop, Cursor, Claude Code | agent `internal/discovery` | Built; skips deleted project folders | Yes |
| Secret scanner (text files) | agent `internal/secrets` | Built | Yes |
| Cards, Aadhaar, PAN, passports (text, PDF, Word, Excel) | agent `internal/secrets`, `internal/doctext` | Built | No |
| Photos and scanned PDFs (Apple Vision helper) | agent `vision/` | Built; real Vision checked on GitHub's Mac | No |
| On-device AI: confidential documents, fewer false alarms | agent `ml/` (Apple's on-device model) | Built; compiled on a Mac, its answers not yet checked (needs macOS 26) | No |
| Explanations on the server | `backend/app/explain` | Built | No |
| AI risk rules AI-001 to AI-004 | `backend/app/rules` | Built | No |
| MCP proxy and its risks AI-005, AI-006 | agent `internal/mcpproxy`, `backend/app/devices` | Built | Yes: an event caught and uploaded on a real Mac |
| Dashboard: devices, reach map, risks, AI activity | `frontend` | Built | Partly |
| AWS scanner: S3, IAM, RDS, KMS, CloudTrail | `backend/app/cloud/aws` | Built | No (simulated account only) |
| Effective access engine (S3) | `backend/app/cloud/access` | Built | No |
| AWS rules (19), scheduled scans, scan history | `backend/app/rules`, `backend/app/cloud` | Built | No |
| Dashboard: Glass console look, Overview, AI access map, Findings, AI activity | `frontend`, `backend/app/overview` | Built | No (made-up data only) |
| Dashboard: Cloud pages | `frontend/features/cloud` | Built | No |
| Fix-it workflows: guided fixes, fix queue, verify on next scan | `backend/app/remediation`, agent `fix`, `frontend/features/fixes` | Built | No |
| One-command local stack (`make up`) | `docker-compose.yml`, `Makefile` | Built | No (Docker not run yet) |
| Agent as a background service; Mac installer (unsigned) | agent `internal/service`, `make pkg` | Built, unsigned | No |
| Windows and Linux agents | agent (per-OS paths, key stores, skip lists) | Built, unsigned | Linux: fixture scan passes; Windows: CI only |

## Next

1. Real tests: an AWS account scan, the agent running as a service on a Mac, `make up`.
2. A signed and notarized Mac installer (needs an Apple Developer ID).
3. Cloud content scanning with a customer-hosted data plane (phase 7).
4. Condition evaluation in the access engine, and AI agents with cloud roles (phase 6).
5. Hardening and an outside security review before the first customer.

The original 8-phase, cloud-first plan is kept for reference in the
[technical blueprint](product/technical-blueprint.md), section 13.
