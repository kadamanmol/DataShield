# DataShield --- Chat Summary

**Date:** 9 December 2026\
**Purpose:** Consolidated record of the product decisions and
implementation direction established in this conversation.

## 1. Project overview

The project is to build **DataShield**, an enterprise data and AI
security platform inspired by the capabilities of modern data-security
platforms such as Cyera, while developing an independent architecture
and implementation.

**Product name:** DataShield

**Product slogan:**\
\> Discover Everything. Understand Every Risk. Protect Every Data Asset.

## 2. Decisions finalized

  -----------------------------------------------------------------------
  Decision                            Final choice
  ----------------------------------- -----------------------------------
  Product name                        DataShield

  Deployment model                    Hybrid

  Product scope                       Full platform

  Development environments            Synthetic environment + real AWS
                                      test account
  -----------------------------------------------------------------------

### Hybrid deployment

-   SaaS-hosted control plane.
-   Customer-hosted data plane.
-   Customer data plane initiates outbound connections to the control
    plane.
-   Sensitive raw content remains in the customer environment by
    default.
-   The control plane receives metadata, classifications, evidence,
    identity relationships, scan results and findings.

### Full product scope

The intended product includes:

1.  Data Security Posture Management (DSPM)
2.  Data Loss Prevention (DLP)
3.  Identity Security
4.  AI Agent Security
5.  Security Operations and Risk Intelligence

### Development environments

Build and validate against both: - A synthetic environment for
repeatable scenarios and automated tests. - An isolated real AWS test
account using fabricated test data and read-only access initially.

## 3. Product capabilities discussed

### DSPM

-   Discover cloud storage and data assets.
-   Inventory data assets and objects.
-   Classify sensitive data.
-   Detect public exposure, weak encryption, external sharing and risky
    configurations.
-   Track data relationships and lineage where supported.

### DLP

-   Define data movement policies.
-   Detect and record policy violations.
-   Support enforcement points such as endpoint, web gateway/proxy,
    SaaS/API and AI/MCP middleware.
-   Provide policy outcomes such as allow, deny, redact,
    approval-required and log.

### Identity Security

-   Inventory human users, service accounts, roles and workload
    identities.
-   Map permissions and access paths.
-   Identify excessive or unused permissions.
-   Support least-privilege recommendations.

### AI Agent Security

-   Inventory AI agents, models, MCP servers and tool connections.
-   Track agent activity and data access.
-   Apply runtime policies to agent/tool interactions.
-   Detect unapproved MCP servers and unauthorized access to sensitive
    data.

### Risk Intelligence and Security Operations

-   Correlate evidence across data, identity and AI activity.
-   Generate prioritized findings.
-   Group related alerts and support investigation.
-   Provide analyst summaries, audit trails and reports.
-   Keep destructive or high-impact remediation behind explicit
    approval.

## 4. Architecture direction

The architecture is a hybrid control-plane/data-plane design.

### Control plane

Responsible for: - Authentication and authorization. - Organizations and
tenant management. - Asset inventory and classification metadata. -
Findings and risk scores. - Policy management. - Remediation
approvals. - Audit logs and reports. - Dashboard and APIs.

### Customer data plane

Responsible for: - Cloud discovery and scanning. - Local metadata
collection. - Local content inspection and classification. - Policy
enforcement at supported integration points. - Event processing and
forwarding. - Secure communication with the control plane.

The initial implementation should be a modular monolith rather than a
premature microservices architecture.

## 5. Technology direction

-   Frontend: Next.js, React, TypeScript, Tailwind CSS.
-   Backend: Python, FastAPI, Pydantic, SQLAlchemy and Alembic.
-   Data: PostgreSQL; Redis for background jobs and caching.
-   Background work: Celery or a similarly lightweight worker setup.
-   Classification: Microsoft Presidio, regular expressions and ML
    models as appropriate.
-   Infrastructure: Docker, AWS and Terraform/CloudFormation.
-   Observability: OpenTelemetry, Prometheus, Grafana and Sentry.
-   Testing: pytest, integration tests, security scanning and
    browser-based end-to-end tests.

Avoid introducing Kafka, a graph database, Kubernetes or large local
LLMs until actual requirements justify them.

## 6. AWS integration direction

Start with: - S3 discovery. - IAM role and permission inspection.

Use cross-account AWS STS AssumeRole with an external ID and a read-only
role. Do not use permanent AWS access keys.

RDS, CloudTrail and Security Hub can be added in later phases.

## 7. Data and security principles

-   Tenant isolation must be enforced in the API and database.
-   Use PostgreSQL row-level security (RLS) for tenant-owned data.
-   Derive tenant context from verified membership, not an untrusted
    client-supplied tenant ID.
-   Use short-lived credentials and TLS/mTLS where appropriate.
-   Sign policy bundles and scan results.
-   Make event ingestion idempotent.
-   Redact secrets from logs.
-   Preserve protected, append-only audit records.
-   Keep raw customer documents and sensitive records inside the
    customer environment by default.
-   Clearly label synthetic findings and test data.

## 8. Risk scoring concept

A provisional weighted score was proposed:

  Factor                Initial weight
  ------------------- ----------------
  Data sensitivity                 30%
  Exposure                         25%
  Access risk                      20%
  Identity risk                    15%
  Compliance impact                10%

Initial severity bands: - 0--24: Low - 25--49: Medium - 50--74: High -
75--100: Critical

These are starting assumptions only. Scores must be calibrated using
labeled scenarios, versioned and explainable. Missing evidence must not
silently be interpreted as zero risk.

## 9. Synthetic and real-world validation

### Synthetic environment

Use Docker Compose, PostgreSQL, LocalStack where supported and seeded
scenarios such as: - Synthetic PII in S3. - Financial and confidential
sample data. - Publicly exposed buckets. - Unencrypted objects. -
Overprivileged IAM roles. - Unused service accounts. - AI agents with
excessive access. - Unapproved MCP connections. - DLP policy violations.

### Real AWS test account

-   Use an isolated test account.
-   Create a dedicated read-only role.
-   Configure external ID and STS AssumeRole.
-   Use fabricated test data only.
-   Validate discovery, IAM inspection, local classification, metadata
    upload and dashboard reconciliation.
-   Do not run destructive remediation against real resources during the
    initial validation phase.

## 10. Roadmap agreed

The initial planning estimate is 20 weeks for a focused team. A solo
developer should expect a longer schedule.

  -----------------------------------------------------------------------
  Phase                   Target                  Main outcome
  ----------------------- ----------------------- -----------------------
  1                       Week 1                  Repository, local
                                                  infrastructure and
                                                  development foundation

  2                       Weeks 2--3              Core platform,
                                                  organizations,
                                                  authentication and
                                                  tenant isolation

  3                       Weeks 4--6              Cloud discovery, asset
                                                  inventory and
                                                  classification

  4                       Weeks 7--8              Risk engine and
                                                  findings

  5                       Weeks 9--10             Identity inventory and
                                                  access analysis

  6                       Weeks 11--13            DLP policy and event
                                                  workflows

  7                       Weeks 14--16            AI agent and MCP
                                                  security

  8                       Weeks 17--20            Remediation workflows,
                                                  hardening and
                                                  validation
  -----------------------------------------------------------------------

## 11. Repository structure direction

The planned monorepo contains: - `frontend/` - `backend/` -
`data-plane/` - `workers/` - `ml/` - `infrastructure/` -
`synthetic-environment/` - `docs/` - `scripts/` - `.github/workflows/`

The detailed proposed structure is in the separate **DataShield
Technical Blueprint** document.

## 12. Sprint 1 implementation checklist

-   [ ] Create the monorepo and base folder structure.
-   [ ] Configure Next.js frontend.
-   [ ] Configure FastAPI backend.
-   [ ] Configure PostgreSQL and Redis through Docker Compose.
-   [ ] Create organization, user and membership models.
-   [ ] Implement authentication foundation.
-   [ ] Implement organization-scoped authorization.
-   [ ] Add database migrations.
-   [ ] Create the dashboard shell.
-   [ ] Add API health endpoint.
-   [ ] Add CI checks and automated tests.
-   [ ] Add the initial synthetic environment.
-   [ ] Document setup and environment variables.

### Sprint 1 definition of done

-   Docker Compose starts the local stack.
-   The dashboard loads.
-   A test user can authenticate.
-   An organization can be created and selected.
-   Tenant-scoped access is enforced.
-   The backend connects to PostgreSQL.
-   Automated tests pass.
-   The health endpoint reports service status.
-   Synthetic data and findings are visibly labeled as synthetic.

## 13. Immediate next implementation step

Begin Sprint 1 by creating the actual starter repository: 1. Monorepo
scaffolding. 2. Docker Compose for the lightweight local stack. 3.
FastAPI application and health endpoint. 4. PostgreSQL models and first
Alembic migration. 5. Next.js dashboard shell. 6. Initial tests and
setup documentation.

Build and validate each milestone before proceeding to the next one.
