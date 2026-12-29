# Roadmap (planning estimate for a focused team; a solo developer should allow longer)

Updated 28 December 2026 for the two-track direction: AI exposure on devices
first, company data next, on one architecture. See
[docs/product/architecture-two-tracks.md](product/architecture-two-tracks.md).

| Phase | Track | Outcome | State |
|---|---|---|---|
| 1 | Shared | Repo, local infrastructure, foundation | Done |
| 2 | Shared | Core platform: orgs, auth, tenant isolation | Done: backend, dashboard login, organization switching |
| 3 | Device | AI device exposure MVP: macOS agent, AI tool discovery, reach map, secret scanning, "What your AI can reach" page ([spec](product/features/ai-device-exposure.md), milestones M1 to M6) | In progress: M1 to M5 built and wired; M6 validation on a real test Mac next |
| 4 | Shared | Risk engine and findings across sources | Not started |
| 5 | Company data | AWS S3 and IAM discovery with a hosted read-only scanner ([spec](product/features/cloud-discovery.md)) | Not started |
| 6 | Company data | Effective access analysis, including AI agents with cloud roles | Not started |
| 7 | Both | Content classification beyond secrets; customer-hosted data plane; Windows and Linux agents | Not started |
| 8 | Both | DLP and local MCP proxy (log, redact, block) | Not started |
| 9 | Both | Remediation workflows, hardening, validation | Not started |

No durations are set for the new phases yet. The original 8-phase, cloud-first
plan is kept for reference in the [technical blueprint](product/technical-blueprint.md), section 13.

Next: **Phase 2 finish + Phase 3 M1**: dashboard login and organization
switching, device registration API, and the generic assets, accessors,
access edges and findings tables with forced RLS.
