# DataShield --- Technical Implementation Blueprint

**Version:** 1.0\
**Date:** 9 December 2026\
**Status:** Initial architecture and implementation plan

> **Update, 28 December 2026:** the build order changed. DataShield now builds AI
> exposure on devices first and company data (this blueprint's cloud-first plan) next, on
> one architecture. Where this blueprint differs, the
> [two-track architecture](architecture-two-tracks.md) and the
> [roadmap](../roadmap.md) take precedence. The rest of this document still describes the
> company data track.

## 1. Executive summary

DataShield is a hybrid enterprise data and AI security platform. It
combines data discovery and classification, data-loss prevention,
identity security, AI agent security, risk intelligence and security
operations.

**Product name:** DataShield\
**Slogan:** *Discover Everything. Understand Every Risk. Protect Every
Data Asset.*

The initial release should prioritize a secure, demonstrable end-to-end
workflow over broad but shallow feature coverage. Start with AWS S3 and
IAM, a customer-hosted data-plane agent, a SaaS-style control plane,
evidence-backed findings and a dashboard.

## 2. Product goals and boundaries

### Goals

-   Discover data assets across supported cloud environments.
-   Classify sensitive data while minimizing movement of raw content.
-   Identify exposure and risky configurations.
-   Understand identities, permissions and access paths.
-   Inventory AI agents, models, MCP servers and tool connections.
-   Detect and enforce data movement policies at supported enforcement
    points.
-   Correlate evidence into explainable risk findings.
-   Support controlled remediation with approvals and auditability.

### Initial non-goals

-   Supporting every cloud provider and SaaS application in the first
    release.
-   Building a full endpoint agent before the policy and event
    architecture is proven. *(Lifted on 28 December 2026: a lightweight
    macOS device agent for AI exposure is now the first track. Endpoint
    DLP enforcement remains a non-goal.)*
-   Autonomous destructive remediation.
-   Sending raw customer documents to the SaaS control plane by default.
-   Deploying microservices, Kafka, Kubernetes or a graph database
    before scale requires them.

## 3. Deployment architecture

### 3.1 Hybrid model

**Control plane:** SaaS-hosted service responsible for tenant
management, authentication, APIs, dashboard, inventory metadata,
policies, findings, risk, approvals, audit and reporting.

**Data plane:** Customer-hosted components responsible for cloud
scanning, metadata collection, local content inspection, classification,
policy enforcement, event processing and secure forwarding.

The data plane should initiate outbound connections. Avoid requiring
inbound access into customer networks.

### 3.2 Data flow

1.  An administrator registers a cloud integration in the control plane.
2.  The control plane issues a scoped integration configuration.
3.  The customer data plane obtains short-lived cloud credentials using
    the configured role.
4.  The data plane discovers resources and collects permitted metadata.
5.  Content inspection and classification occur locally when enabled.
6.  The data plane produces signed scan results and evidence records.
7.  The control plane validates the sender, tenant, signature and event
    identity.
8.  Inventory and findings are updated idempotently.
9.  Analysts investigate findings and can request an approved
    remediation.

### 3.3 Trust boundaries

-   Customer cloud account.
-   Customer-hosted data plane.
-   Control-plane API.
-   Tenant-specific database context.
-   Background worker and event queues.
-   External integrations and enforcement points.

Each boundary needs explicit authentication, authorization, validation,
logging and failure handling.

### 3.4 Secure communication

-   TLS for all network communication; use mTLS where practical for
    data-plane identity.
-   Short-lived tokens and credentials.
-   Signed scan results and policy bundles.
-   Credential rotation and revocation.
-   Idempotency keys for event and job ingestion.
-   Retry with bounded exponential backoff.
-   Strict schema validation.
-   No secrets in logs or error responses.
-   Explicit versioning for agent, policy and event schemas.

## 4. Functional modules

### 4.1 DSPM --- Data Security Posture Management

**Capabilities** - Cloud account and resource discovery. - S3 bucket and
object metadata inventory. - Data asset and object catalog. -
Sensitive-data classification. - Public access and external-sharing
detection. - Encryption and configuration checks. - Data lineage and
relationship metadata where supported. - Evidence-backed findings.

**Initial AWS scope** - S3 buckets. - S3 object metadata. - Bucket
policies and access configuration. - IAM roles and policies relevant to
discovered data. - Optional CloudTrail and Security Hub integration in
later phases.

**Example finding** - A bucket is publicly accessible and contains
objects classified as personal information.

### 4.2 Classification service

Use layered detection: 1. File and object metadata. 2. Deterministic
patterns and regular expressions. 3. Microsoft Presidio recognizers. 4.
Optional ML classifiers for document context. 5. Human review and
feedback for uncertain cases.

Potential labels: - Public - Internal - Confidential - Restricted -
Personal data - Financial data - Credentials/secrets

Store classification evidence and confidence, not just a label. Preserve
detector version and timestamp so results can be reproduced and
compared.

### 4.3 DLP --- Data Loss Prevention

DLP is a policy and event architecture, not merely a dashboard.

**Policy lifecycle** 1. Create policy. 2. Define data labels and
conditions. 3. Define source, destination and actor constraints. 4.
Define action. 5. Test in monitor-only mode. 6. Review false positives.
7. Enable enforcement at a supported integration point. 8. Review
violations and tune policy.

**Initial policy actions** - `allow` - `log` - `alert` - `redact` -
`require_approval` - `deny`

**Potential enforcement points** - API and SaaS middleware. - AI agent
and MCP middleware. - Web gateway/proxy. - Endpoint integration in a
later phase.

Do not claim universal DLP coverage until the relevant endpoint or
network enforcement integration exists.

### 4.4 Identity Security

Inventory: - Human users. - Service accounts. - Cloud roles. - Workload
identities. - Application identities.

Analyze: - Effective permissions. - Resource access. - Cross-account
trust. - Public or external principals. - Unused or stale identities. -
Excessive privileges. - Access paths to sensitive assets.

Initial AWS analysis should focus on IAM roles, trust policies, attached
policies and the relationship between identities and S3 resources.
Clearly distinguish observed permissions from inferred effective access.

### 4.5 AI Agent Security

Inventory: - AI agents and applications. - Models and model providers. -
MCP servers. - Tools and integrations. - Agent-to-tool connections. -
Agent events and data-access requests.

Runtime policy decisions: - Allow. - Deny. - Redact. - Require human
approval. - Log and alert.

Record the actor, agent, model, tool, destination, policy version,
decision, evidence and timestamp. The enforcement layer must be placed
in the actual request path; passive telemetry alone cannot block an
action.

### 4.6 Risk intelligence

Correlate data sensitivity, exposure, identity permissions, AI access
and policy violations into findings.

Every finding should include: - Stable rule identifier. - Severity and
score. - Affected asset or identity. - Evidence references. -
Explanation of why it matters. - First-seen and last-seen timestamps. -
Detection/rule version. - Suggested remediation. - Status and owner.

### 4.7 Security operations

-   Findings queue.
-   Alert grouping and deduplication.
-   Investigation timeline.
-   Evidence display.
-   Analyst notes and assignment.
-   Reports and exports.
-   Audit history.
-   Approval workflow for remediation.

Keep analyst assistance explainable. AI-generated summaries must cite
the underlying evidence and must not invent facts.

## 5. Technology stack

  -----------------------------------------------------------------------
  Layer                   Proposed technology     Purpose
  ----------------------- ----------------------- -----------------------
  Frontend                Next.js, React,         Web application
                          TypeScript              

  UI                      Tailwind CSS            Styling and design
                                                  system

  Charts                  Recharts                Risk and inventory
                                                  visualizations

  Graph views             React Flow              Identity/access
                                                  relationship
                                                  visualization

  Data fetching           TanStack Query          API state and caching

  Backend                 Python, FastAPI         REST API

  Validation              Pydantic                Request and event
                                                  validation

  ORM                     SQLAlchemy              Database access

  Migrations              Alembic                 Schema evolution

  Database                PostgreSQL              Tenant and product data

  Cache/queue             Redis                   Background work and
                                                  caching

  Workers                 Celery or lightweight   Scans and asynchronous
                          worker process          jobs

  Classification          Presidio, regex,        Sensitive-data
                          scikit-learn            detection

  ML extensions           Hugging Face, PyTorch   Optional advanced
                                                  classification

  Object storage          S3 or MinIO             Reports and controlled
                                                  artifacts

  Packaging               Docker                  Local and customer
                                                  data-plane deployment

  IaC                     Terraform and/or        Repeatable
                          CloudFormation          infrastructure

  Observability           OpenTelemetry,          Traces, metrics and
                          Prometheus, Grafana,    errors
                          Sentry                  

  CI/security             GitHub Actions, Bandit, Build and security
                          Semgrep, Trivy          checks
  -----------------------------------------------------------------------

Start with a modular monolith. Split services only when deployment,
ownership, scaling or reliability requirements justify it.

## 6. AWS integration design

### 6.1 First supported services

**S3** - Bucket discovery. - Region and configuration metadata. -
Public-access configuration. - Encryption configuration. - Bucket
policies. - Object metadata and optional local content inspection.

**IAM** - Roles and trust policies. - Attached and inline policies. -
Relevant identity-to-resource relationships. - Excessive privilege
indicators.

Later integrations may include RDS, CloudTrail and Security Hub.

### 6.2 Authentication

Use cross-account AWS STS AssumeRole with: - A dedicated read-only
role. - An external ID. - Short-lived STS credentials. - Least-privilege
permissions. - No permanent access keys stored in DataShield.

The customer should be able to revoke the role trust relationship to
stop access.

### 6.3 Scanner behavior

-   Enumerate resources with pagination.
-   Respect AWS API throttling.
-   Use bounded concurrency.
-   Retry transient errors.
-   Record partial scan status.
-   Store scanner version and scan timestamps.
-   Distinguish unsupported, inaccessible and empty resources.
-   Do not report a failed inspection as a clean result.

## 7. Database design

Use PostgreSQL. Tenant-owned tables must have an organization/tenant key
and appropriate constraints.

### 7.1 Core entities

  Entity/table                Purpose
  --------------------------- ------------------------------------------
  `organizations`             Tenant organizations
  `users`                     User identities
  `memberships`               User-to-organization membership and role
  `cloud_accounts`            Connected cloud accounts
  `data_plane_instances`      Registered customer data-plane agents
  `scan_jobs`                 Scan requests and status
  `scan_results`              Scan outcomes and statistics
  `data_assets`               Buckets, databases and other assets
  `data_objects`              Object-level metadata where required
  `classifications`           Labels assigned to assets or objects
  `classification_evidence`   Detector evidence and confidence
  `identities`                Human, service and workload identities
  `identity_permissions`      Permission relationships
  `ai_agents`                 AI agent inventory
  `ai_models`                 Model inventory
  `mcp_servers`               MCP server inventory
  `agent_connections`         Agent-to-tool/server relationships
  `agent_events`              Runtime agent activity
  `dlp_policies`              DLP policy definitions
  `dlp_violations`            Policy violations
  `enforcement_events`        Allow/deny/redact/approval decisions
  `findings`                  Security findings
  `risk_scores`               Versioned risk calculations
  `risk_evidence`             Evidence contributing to scores
  `remediation_actions`       Proposed and executed changes
  `remediation_approvals`     Approval records
  `audit_logs`                Protected audit trail
  `reports`                   Generated report metadata

### 7.2 Schema principles

-   Use UUID primary keys where appropriate.
-   Include `organization_id` on tenant-owned rows.
-   Use tenant-scoped foreign keys where feasible.
-   Add indexes for tenant, status, severity, asset and timestamp
    queries.
-   Use migrations for every schema change.
-   Keep event IDs unique within their intended scope.
-   Store timestamps in UTC.
-   Version detection rules and risk models.
-   Define retention and deletion policies.
-   Protect audit records from ordinary update/delete operations.

### 7.3 Row-level security

Enable PostgreSQL RLS on tenant-owned tables.

At the start of each request/transaction: 1. Authenticate the user. 2.
Verify organization membership. 3. Resolve the authorized organization
context. 4. Set the tenant context transaction-locally. 5. Execute
queries under a restricted application database role.

Do not rely on frontend filtering or a client-provided `organization_id`
as the security boundary. Test cross-tenant reads and writes explicitly.

## 8. API design

Base path: `/v1`

Use OAuth2/OIDC-compatible authentication, short-lived access tokens and
server-side authorization.

### 8.1 API groups

  -----------------------------------------------------------------------
  Domain                              Example routes
  ----------------------------------- -----------------------------------
  Authentication                      `/auth/*`

  Organizations                       `/organizations`,
                                      `/organizations/{id}/members`

  Integrations                        `/integrations/aws`,
                                      `/integrations/{id}`

  Scans                               `/scans`, `/scans/{id}`

  Assets                              `/assets`, `/assets/{id}`

  Classification                      `/assets/{id}/classifications`

  Identities                          `/identities`,
                                      `/identities/{id}/permissions`

  Access paths                        `/access-paths`

  DLP                                 `/dlp/policies`, `/dlp/violations`,
                                      `/dlp/events`

  AI security                         `/ai/agents`, `/ai/connections`,
                                      `/ai/events`, `/ai/policies`

  Findings                            `/findings`, `/findings/{id}`

  Risk                                `/risk/summary`, `/risk/scores`

  Remediation                         `/remediations`,
                                      `/remediations/{id}/approve`

  Audit                               `/audit-logs`

  Reports                             `/reports`

  Data plane                          `/data-plane/register`,
                                      `/data-plane/heartbeat`,
                                      `/data-plane/events`
  -----------------------------------------------------------------------

### 8.2 Example AWS integration request

``` json
{
  "provider": "aws",
  "account_id": "123456789012",
  "role_arn": "arn:aws:iam::123456789012:role/DataShieldReadOnly",
  "external_id": "customer-generated-external-id"
}
```

Validate account ID, ARN, role trust, external ID and authorized tenant
context. Never return credentials in API responses.

### 8.3 Example scan request

``` json
{
  "integration_id": "uuid",
  "scan_type": "s3_inventory",
  "scope": {
    "regions": ["us-east-1"]
  },
  "mode": "metadata_only"
}
```

### 8.4 API requirements

-   Consistent error envelope.
-   Pagination and filtering.
-   Idempotency keys for create/event operations.
-   Rate limits.
-   Request size limits.
-   Schema validation.
-   Webhook signature verification.
-   Secret redaction.
-   OpenAPI documentation and versioning.
-   Authorization checks at every resource boundary.

## 9. Risk engine

### 9.1 Initial score

A provisional weighted score:

\[ R = 0.30S + 0.25E + 0.20A + 0.15I + 0.10C \]

Where: - (S): data sensitivity. - (E): exposure. - (A): access risk. -
(I): identity risk. - (C): compliance impact.

Each factor is normalized to a 0--100 scale.

### 9.2 Initial severity bands

      Score Severity
  --------- ----------
      0--24 Low
     25--49 Medium
     50--74 High
    75--100 Critical

These weights and thresholds are provisional. Calibrate using labeled
synthetic and real test scenarios. Store the risk model version and
factor-level evidence with each score. Unknown data must remain unknown
rather than being silently assigned zero.

### 9.3 Initial detection rules

  Rule     Example detection
  -------- ------------------------------------------------------------
  DS-001   Publicly accessible bucket contains personal data
  DS-002   Sensitive data stored without required encryption
  DS-003   Identity has excessive permissions
  DS-004   Service account appears unused or stale
  DS-005   Sensitive asset is shared externally
  DS-006   AI agent can access data outside its approved scope
  DS-007   Unapproved MCP server or tool connection detected
  DS-008   Confidential data sent to an unauthorized destination
  DS-009   Privileged change lacks required review
  DS-010   Sensitive data stored or processed in an unapproved region

Every rule needs tests, evidence requirements, severity logic and
remediation guidance.

## 10. Frontend information architecture

### Main navigation

1.  Overview
2.  Data Inventory
3.  Classification
4.  Risk Center
5.  Identity Security
6.  AI Security
7.  DLP
8.  Remediation
9.  Integrations
10. Reports
11. Audit Logs
12. Administration

### Overview dashboard

Show: - Total discovered assets. - Sensitive assets. - Critical/high
findings. - Publicly exposed assets. - Risk trend. - Identity and
permission risks. - AI agents and MCP connections. - Recent DLP
violations. - Scan health and last scan times.

### UX principles

-   Enterprise-oriented dark theme is a suitable initial direction.
-   Show evidence beside findings.
-   Distinguish synthetic and real account data.
-   Display scan freshness and incomplete coverage.
-   Do not use a risk number without an explanation.
-   Provide drill-down from summary metrics to affected assets and
    evidence.

## 11. Synthetic environment and real AWS validation

### 11.1 Local synthetic environment

Use Docker Compose for: - PostgreSQL. - Redis. - Backend API. -
Frontend. - Worker. - Data-plane agent. - LocalStack where the required
AWS API behavior is supported.

Seed scenarios: - Synthetic PII in S3 objects. - Financial sample
data. - Confidential business documents. - Public bucket. - Unencrypted
objects. - Overprivileged IAM role. - Stale service account. - AI agent
with unauthorized access. - Unapproved MCP server. - DLP policy
violation.

All records and dashboard views must visibly identify synthetic data.

### 11.2 Real AWS test account

Use a separate, isolated test account: - Create a dedicated read-only
IAM role. - Configure external ID and role trust. - Use fabricated test
data only. - Start with S3 and IAM. - Enable CloudTrail if useful for
later validation. - Do not run destructive remediation.

### 11.3 Validation sequence

1.  Register the AWS integration.
2.  Validate STS AssumeRole.
3.  Discover S3 buckets.
4.  Inspect bucket policies and public-access configuration.
5.  Inspect encryption configuration.
6.  Collect object metadata.
7.  Run local content classification on approved test objects.
8.  Upload metadata and evidence.
9.  Verify assets and findings in the dashboard.
10. Compare results with the known test setup.
11. Confirm tenant isolation and audit events.
12. Repeat scans and verify idempotency.

## 12. Repository structure

``` text
datashield/
├── frontend/
│   ├── app/
│   ├── components/
│   ├── features/
│   ├── hooks/
│   ├── lib/
│   └── tests/
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── auth/
│   │   ├── organizations/
│   │   ├── integrations/
│   │   ├── assets/
│   │   ├── discovery/
│   │   ├── classification/
│   │   ├── identities/
│   │   ├── dlp/
│   │   ├── ai_agents/
│   │   ├── risk_engine/
│   │   ├── policies/
│   │   ├── remediation/
│   │   ├── audit/
│   │   ├── reports/
│   │   ├── database/
│   │   └── common/
│   ├── migrations/
│   └── tests/
├── data-plane/
│   ├── agent/
│   ├── connectors/
│   ├── scanners/
│   ├── classification/
│   ├── metadata/
│   ├── policy_runtime/
│   ├── event_forwarder/
│   └── health/
├── workers/
├── ml/
├── infrastructure/
│   ├── docker/
│   ├── terraform/
│   └── aws/
├── synthetic-environment/
│   ├── fixtures/
│   ├── scenarios/
│   └── scripts/
├── docs/
├── scripts/
├── .github/
│   └── workflows/
├── docker-compose.yml
├── .env.example
├── Makefile
└── README.md
```

## 13. Development roadmap

The following is a planning estimate for a focused team, not a
guaranteed delivery schedule. A solo developer should allow more time.

  -----------------------------------------------------------------------
  Phase                   Timeline                Deliverables
  ----------------------- ----------------------- -----------------------
  1\. Foundation          Week 1                  Monorepo, Docker
                                                  Compose, CI, service
                                                  skeletons

  2\. Core platform       Weeks 2--3              Organizations, users,
                                                  auth, tenant isolation,
                                                  dashboard shell

  3\. DSPM discovery      Weeks 4--6              AWS integration, S3
                                                  discovery, inventory,
                                                  classification

  4\. Risk intelligence   Weeks 7--8              Detection rules,
                                                  scoring, findings and
                                                  evidence

  5\. Identity security   Weeks 9--10             IAM inventory,
                                                  permission analysis and
                                                  access relationships

  6\. DLP                 Weeks 11--13            Policy engine, event
                                                  ingestion, violations
                                                  and supported
                                                  enforcement integration

  7\. AI security         Weeks 14--16            Agent/MCP inventory,
                                                  runtime events and
                                                  policy decisions

  8\. Hardening           Weeks 17--20            Approval workflows,
                                                  audit, reports,
                                                  security and end-to-end
                                                  validation
  -----------------------------------------------------------------------

## 14. Sprint 1: detailed execution plan

### Work items

1.  Create the monorepo and directory structure.
2.  Initialize the Next.js frontend.
3.  Initialize FastAPI backend.
4.  Add PostgreSQL and Redis to Docker Compose.
5.  Add environment configuration and `.env.example`.
6.  Create organization, user and membership models.
7.  Add the first Alembic migration.
8.  Implement the authentication foundation.
9.  Implement organization-scoped authorization.
10. Add a backend health endpoint.
11. Create the dashboard shell and navigation.
12. Add automated backend tests.
13. Add linting and CI checks.
14. Add the initial synthetic environment.
15. Write local setup instructions.

### Definition of done

-   [ ] Docker Compose starts the required local services.
-   [ ] Frontend loads.
-   [ ] Backend health endpoint responds.
-   [ ] Backend connects to PostgreSQL.
-   [ ] Test user can authenticate.
-   [ ] Organization can be created and selected.
-   [ ] Tenant-scoped authorization is enforced.
-   [ ] Cross-tenant access tests fail safely.
-   [ ] Migrations run from a clean database.
-   [ ] Automated tests pass.
-   [ ] Synthetic records are clearly labeled.

## 15. Testing and quality strategy

### Backend

-   Unit tests for services and detection rules.
-   API integration tests.
-   Database migration tests.
-   RLS and cross-tenant isolation tests.
-   Authentication and authorization tests.
-   Event idempotency tests.

### Data plane

-   Connector tests with mocked AWS APIs.
-   LocalStack tests where behavior is supported.
-   Throttling and retry tests.
-   Partial scan and inaccessible-resource tests.
-   Signature and schema validation tests.

### Classification and ML

Measure: - Precision. - Recall. - F1 score. - False-positive rate. -
False-negative rate. - Per-label performance. - Drift across detector
versions.

### Security

-   OWASP ZAP.
-   Bandit.
-   Semgrep.
-   Trivy.
-   Dependency vulnerability checks.
-   Secret scanning.
-   Tenant-isolation tests.
-   Audit immutability tests.

### End-to-end scenarios

-   Seed an asset containing synthetic personal data.
-   Make a test bucket publicly accessible.
-   Verify a finding is created with evidence.
-   Change the bucket to private and rescan.
-   Verify finding lifecycle behavior.
-   Test an overprivileged IAM role.
-   Test an AI agent attempting unauthorized data access.
-   Test a DLP transfer policy.
-   Verify remediation approval gates.
-   Simulate scanner outage and recovery.
-   Submit duplicate events and verify idempotent processing.

Acceptance thresholds should be defined from actual test results; do not
present target metrics as achieved performance.

## 16. Security, privacy and operational requirements

-   Enforce tenant isolation in both API and database.
-   Keep customer raw content local by default.
-   Minimize metadata collected and uploaded.
-   Encrypt data in transit and at rest.
-   Use least-privilege roles and short-lived credentials.
-   Rotate and revoke credentials.
-   Protect audit records.
-   Define retention and deletion behavior.
-   Record data-plane health and scan freshness.
-   Surface partial coverage and errors.
-   Require explicit approval for high-impact remediation.
-   Provide rollback where technically possible.
-   Keep policy and risk-model versions.
-   Document incident response and secure upgrade procedures.

## 17. Key engineering risks and mitigations

  -----------------------------------------------------------------------
  Risk                                Mitigation
  ----------------------------------- -----------------------------------
  Scope too broad for first release   Deliver S3/IAM DSPM vertical slice
                                      first

  Tenant data leakage                 RLS, tenant-scoped constraints and
                                      adversarial tests

  Excessive customer data collection  Local inspection and metadata
                                      minimization

  False-positive classifications      Evidence, confidence, tuning and
                                      human review

  Incomplete cloud visibility         Coverage reporting and explicit
                                      partial-scan states

  DLP claims exceed actual            Document and test each enforcement
  enforcement                         point

  Risk scores are misleading          Explainable factors, versioning and
                                      calibration

  Local machine resource limits       Lightweight Compose stack; defer
                                      heavy models and Kubernetes

  Unsafe remediation                  Approval gates, dry-run, audit and
                                      rollback
  -----------------------------------------------------------------------

## 18. First vertical slice recommendation

The first meaningful end-to-end product milestone should be:

**Connect AWS → discover S3 → inspect exposure and encryption → classify
a controlled test object locally → upload metadata/evidence → generate a
finding → show it in the dashboard.**

This proves the core hybrid architecture and creates a foundation for
identity analysis, DLP and AI agent security.

## 19. Immediate next step

Create the starter repository and implement Sprint 1. Keep the local
stack lightweight. Complete and validate each milestone before adding
the next module.
