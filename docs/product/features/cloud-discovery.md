# DataShield --- Feature Deep Dive

**Document:** DSPM --- Feature 1: Cloud Discovery\
**Version:** 1.0\
**Date:** 9 December 2026\
**Status:** Feature specification and implementation plan

> **Update, 28 December 2026:** Cloud Discovery is now part of the company data track,
> built after the AI device exposure MVP (roadmap phase 5). The first cloud version uses a
> hosted read-only scanner for configuration metadata; the customer-hosted data plane
> arrives when file content is scanned. Assets, accessors, access edges and findings use
> the generic model in the [two-track architecture](../architecture-two-tracks.md).

## 1. Purpose

Cloud Discovery is the foundation of DataShield's Data Security Posture
Management (DSPM) capability. It automatically discovers an
organization's cloud environment, identifies where data is stored,
inspects resource configurations and maintains an accurate inventory.

The first implementation target is AWS. The connector architecture
should be extensible to Azure, GCP, databases and SaaS platforms.

### Problem being solved

An enterprise may have multiple cloud accounts, hundreds of storage
resources, databases, IAM roles and separate development and production
environments. Security teams may not know where company data is stored,
which resources contain sensitive information, which buckets are
publicly accessible, which resources have weak configurations, or which
identities can access sensitive resources.

Cloud Discovery solves this visibility problem by automatically
discovering supported cloud resources without requiring customers to
manually register each resource.

## 2. DataShield product domains

The complete product is divided into six major domains:

1.  **DSPM --- Data Security Posture Management:** Discover, classify,
    monitor and protect enterprise data.
2.  **DLP --- Data Loss Prevention:** Monitor and control sensitive data
    movement.
3.  **Identity Security:** Understand who can access what, and whether
    they should.
4.  **AI Agent Security:** Discover AI agents, monitor tool usage and
    enforce runtime policies.
5.  **Risk Intelligence:** Correlate security signals into explainable
    business risks.
6.  **Security Operations:** Investigate findings, manage incidents and
    control remediation.

DSPM is the recommended first domain because data discovery and
classification provide foundational context for identity risk, DLP and
AI security.

## 3. Feature Deep Dive methodology

Every feature should be specified across these dimensions:

  Dimension                 What to define
  ------------------------- ---------------------------------------------
  Purpose                   Problem the feature solves
  User workflow             What an administrator or analyst does
  Functional capabilities   Every sub-feature
  Technical architecture    Components and internal workflow
  Data requirements         Inputs, outputs and database entities
  Detection intelligence    Rules, algorithms and ML models
  Integrations              Cloud APIs, agents and external systems
  UI/UX                     Pages, dashboards and interactions
  Security                  Permissions, isolation and failure handling
  Validation                Test scenarios and acceptance criteria

Maintain a separate feature specification for each major capability so
the product blueprint can evolve into implementation-ready technical
documentation.

## 4. DSPM roadmap

Recommended DSPM feature sequence:

1.  Cloud environment discovery.
2.  Data source and asset inventory.
3.  Automated data classification.
4.  Sensitive information detection.
5.  Data exposure and misconfiguration detection.
6.  Data ownership and lineage.
7.  Continuous monitoring and rescanning.

------------------------------------------------------------------------

# Feature 1 --- Cloud Discovery

## 5. Overview

Cloud Discovery automatically discovers cloud resources and collects
security-relevant configuration metadata.

### Initial AWS scope

-   S3 buckets and object metadata.
-   IAM users, roles and policies.
-   Relevant access relationships.
-   RDS metadata in a later milestone.
-   CloudTrail and Security Hub integrations in later milestones.

### Core capabilities

-   Cloud account connection.
-   Credential and permission validation.
-   Resource discovery.
-   Configuration inspection.
-   Asset normalization.
-   Continuous discovery.
-   Scan health and coverage reporting.

## 6. Cloud Discovery architecture

``` text
                DATA SHIELD CONTROL PLANE
        ┌────────────────────────────────────┐
        │ Integrations / Scan Management     │
        │ Tenant & Authorization             │
        │ Asset Inventory / Findings         │
        │ Dashboard / API                    │
        └──────────────────┬─────────────────┘
                           │
                  Secure outbound channel
                           │
                CUSTOMER-HOSTED DATA PLANE
        ┌──────────────────▼─────────────────┐
        │ Discovery Orchestrator             │
        │                                    │
        │ AWS Credential Provider (STS)      │
        │ Region Enumerator                  │
        │                                    │
        │ ┌──────────┐  ┌─────────────────┐  │
        │ │ S3       │  │ IAM             │  │
        │ │ Scanner  │  │ Scanner         │  │
        │ └──────────┘  └─────────────────┘  │
        │                                    │
        │ Resource Normalizer                │
        │ Asset Upserter                     │
        │ Scan State Manager                 │
        │ Event Publisher                    │
        └──────────────────┬─────────────────┘
                           │
                     AWS STS / APIs
                           │
                ┌──────────▼──────────┐
                │ Customer AWS       │
                │ Account            │
                │ S3 / IAM / RDS ... │
                └────────────────────┘
```

### 6.1 Control plane responsibilities

-   Tenant and organization management.
-   Authentication and authorization.
-   Cloud integration registration.
-   Scan scheduling and management.
-   Asset inventory.
-   Findings and risk.
-   Dashboard and reporting.

### 6.2 Customer data plane responsibilities

-   Cloud discovery and scanning.
-   Local metadata collection.
-   Local content inspection when enabled.
-   Event processing.
-   Secure result forwarding.
-   Data-plane health reporting.

The customer data plane should initiate outbound connections. Avoid
requiring inbound access into customer networks.

## 7. Sub-feature A --- Cloud account integration

### User workflow

1.  Open **Integrations**.
2.  Select AWS.
3.  Enter AWS account ID.
4.  Configure the DataShield IAM role and external ID.
5.  Verify the connection.
6.  Select regions to scan.
7.  Start discovery.

### Example connection configuration

``` json
{
  "provider": "aws",
  "account_id": "123456789012",
  "role_arn": "arn:aws:iam::123456789012:role/DataShieldReadOnly",
  "external_id": "customer-generated-id",
  "regions": ["ap-south-1", "us-east-1"]
}
```

### Connection validation

-   Verify the assumed role's account ID.
-   Confirm STS role assumption succeeds.
-   Check required read-only permissions.
-   Check selected regions are accessible.
-   Associate the integration with the authenticated tenant.
-   Report missing permissions clearly.

### Authentication and credential security

Use cross-account AWS STS AssumeRole with an external ID and short-lived
credentials.

-   Use a dedicated read-only IAM role.
-   Do not request permanent AWS access keys.
-   Do not store long-lived access keys.
-   Support revocation by removing the role trust relationship.
-   Keep credential references separate from ordinary integration
    metadata.

## 8. Sub-feature B --- Resource discovery

After connecting an account, DataShield discovers supported cloud
resources.

  AWS service   What DataShield discovers                           Priority
  ------------- --------------------------------------------------- ----------
  S3            Buckets, object metadata, policies and encryption   P0
  IAM           Users, roles, policies and trust relationships      P0
  RDS           Database instances and configuration metadata       P1
  CloudTrail    Audit configuration and activity signals            P1
  KMS           Encryption keys and configuration metadata          P1
  EBS           Volume metadata and encryption configuration        P2
  Redshift      Warehouse and cluster metadata                      P2
  DynamoDB      Tables and configuration metadata                   P2

P0 means essential for the first vertical slice. P1 and P2 services are
future extensions.

## 9. Sub-feature C --- Discovery engine

The discovery engine should not be one large script. It should be an
orchestrator that invokes independent cloud connectors and scanners.

### Internal components

  -----------------------------------------------------------------------
  Component                           Responsibility
  ----------------------------------- -----------------------------------
  Discovery orchestrator              Creates and coordinates scan jobs

  AWS credential provider             Obtains and refreshes temporary
                                      credentials

  Region enumerator                   Determines accessible AWS regions

  S3 connector                        Communicates with S3 APIs

  IAM connector                       Communicates with IAM APIs

  Resource normalizer                 Converts AWS responses into the
                                      common asset format

  Asset upserter                      Creates or updates inventory
                                      records

  Scan state manager                  Tracks progress, errors and
                                      completion

  Event publisher                     Sends scan results to the control
                                      plane
  -----------------------------------------------------------------------

### Discovery workflow

1.  Create a scan job.
2.  Authenticate by assuming the customer's AWS role.
3.  Enumerate regions and resources.
4.  Inspect configurations.
5.  Normalize results.
6.  Persist inventory records.
7.  Report status, coverage, warnings and errors.

### Two discovery depths

**Mode 1 --- Infrastructure discovery**

Discovers cloud accounts, regions, buckets, databases, IAM roles and
policies, and resource configurations. This should be the first
lightweight scan.

**Mode 2 --- Data inventory discovery**

Discovers object metadata, file names and types, object sizes,
last-modified timestamps, storage classes, object-level encryption
metadata where available, and eligibility for optional content
inspection.

This mode can be expensive for buckets containing millions of objects.

**Initial implementation decision:** The first scan is metadata-only. Do
not download every object during infrastructure discovery. Local content
inspection belongs to the Data Classification feature.

## 10. Sub-feature D --- Asset normalization

Cloud providers return different resource formats. DataShield needs one
internal representation.

For example, AWS has S3 buckets, Azure has storage accounts and
containers, and GCP has Cloud Storage buckets. These should map into a
common DataShield asset model.

### Example normalized asset

``` json
{
  "provider": "aws",
  "account_id": "123456789012",
  "asset_type": "object_storage",
  "native_type": "s3_bucket",
  "native_id": "company-finance-data",
  "name": "company-finance-data",
  "region": "ap-south-1",
  "environment": "production",
  "metadata": {
    "encryption_enabled": true,
    "public_access_blocked": true,
    "versioning_enabled": true
  },
  "discovery_status": "active"
}
```

Security-relevant properties should be stored in queryable structured
columns or normalized configuration records. Do not put the entire
security model into an opaque JSON field.

### Stable asset identity

Every discovered asset needs a stable identity.

For AWS, use a canonical resource identifier such as an ARN where one
exists. For S3 buckets, use a provider-specific canonical identity based
on partition, account and bucket name.

This prevents duplicate assets when a scan runs again, a resource is
rediscovered, a customer reconnects an integration, or multiple scanners
observe the same resource.

## 11. Sub-feature E --- Continuous discovery

A one-time scan is insufficient because cloud environments change.

  Scan type              Purpose
  ---------------------- -----------------------------------------------
  Initial scan           Discover all supported resources
  Scheduled scan         Recheck resources at configured intervals
  On-demand scan         Administrator starts a scan
  Targeted scan          Scan a particular account, region or resource
  Event-triggered scan   Recheck a resource after a relevant event

For the first release, implement initial, scheduled and on-demand scans.
Event-triggered discovery can follow after integration with reliable
event sources such as CloudTrail or EventBridge.

### Suggested initial scan frequencies

These are configurable product defaults, not universal security
requirements.

  Resource information           Suggested frequency
  ------------------------------ -------------------------------------------
  Account and region inventory   Every 24 hours
  S3 bucket configuration        Every 6 hours
  IAM configuration              Every 6 hours
  Object metadata                Every 24 hours or configurable
  Content classification         Based on scan policy and change detection

## 12. Sub-feature F --- Discovery health and coverage

DataShield must communicate what it has not inspected.

Example: - 100 buckets discovered. - 90 scanned successfully. - 5
inaccessible. - 3 partially scanned. - 2 unsupported.

The platform must not report this as 100% secure.

### Coverage calculation

\[ `\text{Inspection Coverage}`{=tex} =
`\frac{\text{Successfully inspected eligible resources}}`{=tex}
{`\text{Total eligible discovered resources}`{=tex}} `\times 100`{=tex}
\]

Coverage measures inspection completion, not security posture.

The dashboard should distinguish discovered, successfully inspected,
access denied, partially inspected, unsupported, scan failed and
not-yet-scanned resources.

## 13. AWS scanner --- technical implementation

### 13.1 S3 scanner

  -------------------------------------------------------------------------
  Check                   AWS API / operation       Why it matters
  ----------------------- ------------------------- -----------------------
  List buckets            `ListBuckets`             Discover storage assets

  Bucket region           `GetBucketLocation`       Identify data location

  Public access block     `GetPublicAccessBlock`    Identify public-access
                                                    protections

  Bucket policy           `GetBucketPolicy`         Inspect access
                                                    permissions

  Policy status           `GetBucketPolicyStatus`   Identify public bucket
                                                    policy status

  Encryption              `GetBucketEncryption`     Verify encryption
                                                    configuration

  Versioning              `GetBucketVersioning`     Assess versioning
                                                    configuration

  Logging                 `GetBucketLogging`        Assess access logging

  Tags                    `GetBucketTagging`        Determine ownership and
                                                    environment

  Object listing          `ListObjectsV2`           Discover object
                                                    metadata
  -------------------------------------------------------------------------

Some operations can return expected responses such as `AccessDenied` or
`NoSuchPublicAccessBlockConfiguration`. The scanner must interpret these
correctly rather than treating every exception as a scanner failure.

Object-level inspection must handle pagination, consider request costs,
respect API throttling, support very large buckets and report partial
results accurately.

### S3 scanner output

-   Bucket identity.
-   Account and region.
-   Configuration observations.
-   Object count, if reliably collected.
-   Scan timestamp.
-   Scanner version.
-   Inspection status.
-   Sanitized errors and missing permissions.

### 13.2 IAM scanner

Discover IAM users, IAM roles, managed policies, inline policies, trust
relationships, attached permissions and relevant access relationships.

Useful AWS API operations include:

-   `ListUsers`
-   `ListRoles`
-   `ListPolicies`
-   `GetRole`
-   `ListAttachedRolePolicies`
-   `ListRolePolicies`
-   `GetPolicy`
-   `GetPolicyVersion`

Preserve policy documents and versions for analysis, while securely
handling sensitive metadata.

**Important limitation:** An attached policy is not the same as
effective permissions. AWS authorization can involve identity policies,
resource policies, trust policies, permissions boundaries, session
policies, service control policies, conditions and explicit denies.

The first version should label its analysis accurately and expand toward
effective-access evaluation incrementally.

### 13.3 AWS permission model

The customer attaches a dedicated read-only role. The initial role needs
relevant read/list permissions for the S3 and IAM operations above.

Publish a versioned IAM policy template and test it against the scanner.
Avoid granting write permissions.

The scanner should provide a permission coverage report showing required
permission, permission available, permission denied and feature affected
by the missing permission.

## 14. Database design for Cloud Discovery

Use PostgreSQL. Tenant-owned tables must have an organization/tenant key
and appropriate constraints.

### 14.1 `cloud_accounts`

  -----------------------------------------------------------------------
  Field                   Type                    Purpose
  ----------------------- ----------------------- -----------------------
  id                      UUID                    Primary key

  organization_id         UUID                    Tenant

  provider                VARCHAR                 AWS, Azure, GCP

  account_id              VARCHAR                 Cloud account
                                                  identifier

  display_name            VARCHAR                 User-friendly name

  connection_status       VARCHAR                 Connected, error,
                                                  disabled

  credential_reference    VARCHAR                 Reference to secure
                                                  credential
                                                  configuration

  created_at              TIMESTAMP               Creation time

  last_verified_at        TIMESTAMP               Last successful
                                                  verification
  -----------------------------------------------------------------------

Do not store long-lived AWS access keys in this table.

### 14.2 `data_assets`

  Field              Type        Purpose
  ------------------ ----------- -----------------------------------
  id                 UUID        DataShield asset ID
  organization_id    UUID        Tenant
  cloud_account_id   UUID        Connected account
  provider           VARCHAR     Cloud provider
  asset_type         VARCHAR     Object storage, database, etc.
  native_type        VARCHAR     S3 bucket, RDS instance, etc.
  native_id          VARCHAR     Provider-specific identity
  name               VARCHAR     Asset name
  region             VARCHAR     Cloud region
  environment        VARCHAR     Production, development, unknown
  metadata           JSONB       Additional non-sensitive metadata
  discovery_status   VARCHAR     Active, missing, inaccessible
  first_seen_at      TIMESTAMP   First discovery
  last_seen_at       TIMESTAMP   Most recent discovery
  last_scanned_at    TIMESTAMP   Most recent successful inspection

Add a unique constraint for the appropriate tenant, integration and
canonical resource identity.

### 14.3 `scan_jobs`

  Field                  Type        Purpose
  ---------------------- ----------- ----------------------------------------------
  id                     UUID        Scan ID
  organization_id        UUID        Tenant
  cloud_account_id       UUID        Account being scanned
  scan_type              VARCHAR     Infrastructure, object metadata, etc.
  status                 VARCHAR     Pending, running, completed, partial, failed
  started_at             TIMESTAMP   Start time
  completed_at           TIMESTAMP   Completion time
  resources_discovered   INTEGER     Discovered count
  resources_scanned      INTEGER     Successfully inspected count
  resources_failed       INTEGER     Failed count
  scanner_version        VARCHAR     Scanner build
  error_summary          JSONB       Sanitized error information

### 14.4 Additional tables

-   `cloud_resources`: optional provider-specific configuration records.
-   `scan_findings`: scan observations that may become security
    findings.
-   `scan_permissions`: permission coverage and missing permissions.
-   `scan_schedules`: recurring scan configuration.
-   `scan_events`: detailed scan progress and audit events.
-   `asset_relationships`: relationships between accounts, assets,
    identities and other resources.

Keep `data_assets` as the unified inventory. Do not create a completely
separate asset table for every cloud provider.

## 15. API design for Cloud Discovery

Base path: `/v1`

The frontend communicates with the control plane. The control plane
securely coordinates work with the customer-hosted data plane.

### 15.1 Endpoints

  ----------------------------------------------------------------------------------
  Method                  Endpoint                           Purpose
  ----------------------- ---------------------------------- -----------------------
  POST                    `/v1/integrations/aws`             Register AWS account

  POST                    `/v1/integrations/{id}/verify`     Verify connectivity

  GET                     `/v1/integrations`                 List integrations

  GET                     `/v1/integrations/{id}/coverage`   Permission and scan
                                                             coverage

  POST                    `/v1/scans`                        Start scan

  GET                     `/v1/scans`                        List scan jobs

  GET                     `/v1/scans/{id}`                   Scan status and details

  GET                     `/v1/assets`                       List discovered assets

  GET                     `/v1/assets/{id}`                  Asset details

  POST                    `/v1/assets/{id}/rescan`           Request targeted rescan
  ----------------------------------------------------------------------------------

### 15.2 Example scan response

``` json
{
  "scan_id": "scan-uuid",
  "status": "running",
  "scan_type": "s3_inventory",
  "progress": {
    "resources_discovered": 120,
    "resources_scanned": 75,
    "resources_failed": 2
  },
  "started_at": "2026-12-09T05:30:00Z"
}
```

Counts are illustrative.

### 15.3 Data-plane event contract

``` json
{
  "event_id": "event-uuid",
  "event_type": "asset.discovered",
  "schema_version": "1.0",
  "organization_id": "tenant-uuid",
  "integration_id": "integration-uuid",
  "scan_id": "scan-uuid",
  "scanner": {
    "name": "aws_s3_scanner",
    "version": "0.1.0"
  },
  "asset": {
    "provider": "aws",
    "native_type": "s3_bucket",
    "native_id": "company-finance-data",
    "region": "ap-south-1"
  },
  "observed_at": "2026-12-09T05:30:00Z"
}
```

The backend must derive and verify the tenant from the authenticated
data-plane registration. It must not trust an arbitrary
`organization_id` in the event body.

### API requirements

-   Consistent error envelope.
-   Pagination and filtering.
-   Idempotency keys for create and event operations.
-   Rate limits.
-   Request size limits.
-   Schema validation.
-   Webhook signature verification.
-   Secret redaction.
-   OpenAPI documentation and versioning.
-   Authorization checks at every resource boundary.

## 16. Dashboard and user experience

Cloud Discovery needs dedicated areas under **Integrations** and **Data
Inventory**.

### 16.1 Cloud integrations page

Display connected cloud providers, account names and IDs, connection
status, data-plane health, last successful scan, permission coverage,
scan scheduling and an add-integration action.

### 16.2 Discovery overview

Show: - Connected accounts. - Discovered assets. - Storage resources. -
Database resources. - Identity resources. - Scan coverage. - Failed
scans. - Last discovery time.

### 16.3 Asset inventory page

Recommended filters: - Cloud provider. - Account. - Region. - Resource
type. - Environment. - Discovery status. - Encryption status. -
Public-access status. - Last scanned date.

When an analyst opens an asset, show general information, cloud
configuration, access and permissions, classification status, security
findings, scan history, and related identities and resources.

This inventory becomes foundational because other DataShield modules use
its asset records.

## 17. Security and reliability requirements

  -----------------------------------------------------------------------
  Risk                                Required protection
  ----------------------------------- -----------------------------------
  Credential leakage                  Short-lived STS credentials

  Cross-tenant asset leakage          Tenant-scoped authorization and
                                      PostgreSQL RLS

  Excessive cloud permissions         Dedicated read-only role

  AWS API throttling                  Bounded concurrency and exponential
                                      backoff

  Duplicate asset creation            Canonical IDs and idempotent
                                      upserts

  Incomplete scans                    Partial status and coverage
                                      reporting

  Scanner crash                       Job checkpointing and retry

  Malicious event injection           Authenticated data plane and signed
                                      messages

  Stale inventory                     Last-seen tracking and safe
                                      reconciliation

  False clean status                  Explicit unknown, inaccessible and
                                      unsupported states
  -----------------------------------------------------------------------

### 17.1 Resource disappearance and deletion

If an asset is not found in a scan, do not immediately delete it from
inventory.

It may be absent because it was deleted, the scanner lost permission,
the scan was incomplete, AWS API calls failed, or the region was not
inspected.

Recommended lifecycle:

`Active → Not observed → Missing confirmation → Retired`

Retire an asset only after successful, sufficiently complete discovery
confirms its absence. Preserve historical findings and audit records
according to the retention policy.

## 18. Testing and validation

### 18.1 Synthetic environment

Create a test environment containing: - Three S3 buckets. - One public
bucket. - One private bucket. - One bucket with encryption enabled. -
One bucket with restricted configuration access. - Multiple IAM roles. -
One overprivileged IAM role. - Multiple regions or region configurations
where supported.

LocalStack can cover supported S3 and IAM workflows, but it is not a
complete substitute for real AWS authorization behavior.

### 18.2 Real AWS validation

Use an isolated AWS test account:

1.  Create a read-only role.
2.  Connect it to DataShield.
3.  Verify STS AssumeRole.
4.  Discover S3 buckets.
5.  Inspect bucket configurations.
6.  Discover IAM roles and policies.
7.  Compare results with the AWS console.
8.  Re-run discovery.
9.  Confirm there are no duplicate assets.
10. Remove a test resource and verify safe inventory reconciliation.

### 18.3 Acceptance criteria

-   AWS account can be registered securely.
-   STS AssumeRole works without permanent keys.
-   Connection verification reports missing permissions.
-   S3 buckets are discovered.
-   IAM roles and policies are discovered.
-   Assets are normalized into a unified schema.
-   Repeated scans do not create duplicate assets.
-   Scan failures and partial coverage are visible.
-   Scan history is available.
-   Tenant isolation tests pass.
-   Real AWS results match the known test environment.
-   Disappearing assets are reconciled safely.

## 19. Implementation priorities

  -----------------------------------------------------------------------
  Milestone               Features                Priority
  ----------------------- ----------------------- -----------------------
  CD-01: AWS connection   Account registration,   P0
                          IAM role, STS           
                          verification            

  CD-02: Resource         S3 scanner, IAM         P0
  discovery               scanner, asset          
                          normalization           

  CD-03: Discovery        Scan scheduling,        P1
  operations              history, coverage and   
                          reconciliation          
  -----------------------------------------------------------------------

### Successful first release

A customer connects an AWS account, DataShield discovers its S3 buckets
and IAM roles, stores normalized asset records, and displays the
inventory with scan status and permission coverage.

Do not start advanced classification models until this workflow is
reliable.

## 20. DSPM next features

### Feature 2 --- Data Inventory and Data Mapping

Understand what data exists, where it lives, how it is structured and
how assets relate to one another.

Planned scope: - Object-level inventory. - File metadata extraction. -
Database schema discovery. - Data source mapping. - Asset
relationships. - Data ownership. - Data movement and lineage
foundations.

### Feature 3 --- Automated Data Classification

Identify personally identifiable information (PII), financial
information, credentials and secrets, confidential documents and other
sensitive information.

### Remaining DSPM capabilities

-   Sensitive information detection.
-   Data exposure and misconfiguration detection.
-   Data ownership and lineage.
-   Continuous monitoring and rescanning.

## 21. Recommended next step

Implement Cloud Discovery in three validated milestones:

1.  **CD-01:** AWS account registration, read-only IAM role and STS
    verification.
2.  **CD-02:** S3 and IAM scanners, normalization and inventory
    persistence.
3.  **CD-03:** Scan scheduling, history, coverage and safe asset
    reconciliation.

Complete and validate each milestone before moving to the next DSPM
feature.
