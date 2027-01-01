# Synthetic AWS account (AWS scanner v1 and v2)

A fabricated AWS account built inside [moto](https://github.com/getmoto/moto), so the AWS
scanner (`backend/app/cloud/aws/`), the cloud rules, the worker and the Cloud page can all be
tested against the same account without touching real AWS. Nothing here is a real
account, bucket, user or credential.

- `build_account.py`: builds the account, scans it, fills what moto cannot simulate.
- `answer_sheet.json` (version 1): the rule hits (`findings`), the rules that must **not**
  fire (`must_not_fire`) and the exact `reach` rows the v1 inventory must produce.
- `answer_sheet_v2.json` (version 2): the same for the version 2 account and inventory
  schema_version 2: findings of **all** rules (v1 and the wave 2 rules), and the exact
  effective reach rows the access engine (`app.cloud.access.effective_reach`) must produce.
  See [Version 2](#version-2-wave-2) below.

Every function takes a `version` (1 or 2) and defaults to **1**, so code written against
the v1 account keeps working unchanged.

## Use

```python
from build_account import ACCOUNT_ID, synthetic_account, fill_unsimulated, synthetic_inventory
from app.cloud.aws import scan

with synthetic_account() as session:          # moto mock (with AWS managed policies) + account
    inventory = fill_unsimulated(scan(session, ACCOUNT_ID, schema_version=1))

inventory = synthetic_inventory()             # the same in one call (version 1)

# version 2: the wave 2 account, scanned as schema_version 2 over SCAN_REGIONS
inventory = synthetic_inventory(version=2)
sheet = resolved_answer_sheet(inventory)      # answer_sheet_v2.json with key ARNs filled in
```

`synthetic-environment` is not a package (the hyphen): load the file by path, as
`backend/tests/unit/cloud/synthetic.py` does. From the command line:

```sh
cd backend && python3 ../synthetic-environment/aws/build_account.py > /tmp/inventory.json
cd backend && python3 ../synthetic-environment/aws/build_account.py 2 > /tmp/inventory-v2.json
```

Needs `boto3` and `moto[s3,iam,sts,rds,kms,cloudtrail,ec2,organizations]` (the backend's dev install). `build_account()` must
run inside `mock_aws(config=MOCK_CONFIG)`: moto loads AWS managed policies such as
`AdministratorAccess` only when asked to.

## What the account contains

Account `123456789012` (moto's default). No account-level S3 public access block.

| Bucket | Region | Set up as | Expected rules |
|---|---|---|---|
| `ds-synth-public-site` | us-east-1 | bucket policy `Principal: "*"` GetObject, no block, tag env=prod | AWS-S3-001, 003, 004 |
| `ds-synth-public-acl` | us-east-1 | ACL `public-read`, no block | AWS-S3-001, 003, 004 |
| `ds-synth-open-config` | us-east-1 | block set with all four false, nothing public, AES256 | AWS-S3-002, 003, 004 |
| `ds-synth-private-records` | ap-south-1 | fully blocked, versioned, logged, SSE-KMS, tags | none |
| `ds-synth-access-logs` | ap-south-1 | log target (log-delivery ACL), fully blocked, versioned | AWS-S3-004 |

| Identity | Set up as | Expected rules |
|---|---|---|
| user `ds-synth-admin` | console password, no MFA, `AdministratorAccess`, one key (old, never used) | AWS-IAM-001, 003, 005 |
| user `ds-synth-analyst` | no password, in group `ds-synth-readers` (inline: GetObject on open-config), one key (old, used 3 days ago) | AWS-IAM-004 |
| role `ds-synth-open-trust` | trusted by `"AWS": "*"` | AWS-IAM-002 (high) |
| role `ds-synth-partner` | trusted by account 210987654321, no ExternalId | AWS-IAM-002 (medium) |
| role `ds-synth-partner-safe` | same account, ExternalId required | none |
| role `ds-synth-data-pipeline` | `s3:*` on `arn:aws:s3:::*` | none (reach to every bucket) |
| role `ds-synth-auditor` | `s3:Get*` + `s3:ListBucket` on `*`, Deny `s3:*` on private-records | none (reach minus private-records) |
| role `ds-synth-vpn-reader` | GetObject on private-records with an `aws:SourceIp` condition | none (conditional reach) |
| role `AWSServiceRoleForElasticBeanstalk` | service-linked, inline `*` on `*` | none (service-linked) |
| root | no MFA, active access key (filled in) | AWS-ROOT-001 |

17 findings in all: 5 high, 4 medium, 8 low. 21 reach rows.

## What moto cannot simulate, and how the fixture fills it

`fill_unsimulated(inventory)` sets these after the scan, relative to the inventory's
`scanned_at`, so the answer sheet holds on any day. Rules must measure key age against
`scanned_at`, not the wall clock.

| Fact | Why moto can't | Filled with |
|---|---|---|
| Root MFA and root access keys | moto's credential report has no `<root_account>` row, so the scanner reports `root` as `null`s | `mfa_active: false`, `access_keys_active: true` |
| Access key creation date | moto stamps keys with the current time | admin key 400 days old, analyst key 200 days old |
| Access key last used | moto never records key use (`N/A`) | admin key `null` (never), analyst key 3 days before the scan |

Also not simulated, and handled in the tests instead:

- **AccessDenied on one bucket or one call.** moto does not enforce IAM. `deny_operation(session,
  service, operation, bucket=None)` registers a botocore hook on the session so that call
  answers `AccessDenied` (only for that bucket, if given). Register it before the scan
  creates its clients. The scan must then be `partial: true` with the error on that bucket.
- **Role last used, password last used.** moto leaves them empty; the inventory has `null`.
- **ExternalId enforcement.** moto's `AssumeRole` accepts any external ID and never checks
  the trust policy, so `assume()` tests only cover the call itself and the returned session.
- **Bucket policy status.** moto computes `IsPublic` itself; it agrees with AWS for the
  plain `Principal: "*"` policy used here.

More test helpers (both also fill moto gaps, see below):

- `deny_operation(session, service, operation, bucket=None, *, region=None, code="AccessDenied")`:
  the call answers `code`, optionally only for one bucket or one region.
- `patch_response(session, service, operation, patch)`: `patch(parsed, params)` edits every
  answer to `operation` before the scanner sees it.

## Version 2 (wave 2)

`build_account(version=2)` is the version 1 account plus the additions the wave 2 contract
lists ([wave-2-contract.md](../../docs/product/features/wave-2-contract.md), "Synthetic
account v2"). A v2 scan reads `SCAN_REGIONS` = `["ap-south-1", "us-east-1"]`. Everything
new lives in ap-south-1. Not in an organization, so `organization` is `null`.

| Added | Set up as | Expected rules |
|---|---|---|
| RDS `ds-synth-public-db` | public, unencrypted, backup retention 0 | AWS-RDS-001, 002, 003 |
| RDS `ds-synth-private-db` | private, encrypted with the records key, 7 days of backups | none |
| KMS `alias/ds-synth-open` | customer key, rotation off, key policy `Principal: "*"` (Decrypt, Encrypt, GenerateDataKey), no condition | AWS-KMS-001, AWS-KMS-002 |
| KMS `alias/ds-synth-records` | rotation on, moto's default key policy (account root only: IAM decides) | none |
| KMS `alias/ds-synth-vault` | rotation on, key policy allows only user `ds-synth-admin` (no root delegation) | none |
| trail `ds-synth-regional-trail` | single region, logging, management events, log file validation off | AWS-CT-001 (account), AWS-CT-002 |
| bucket `ds-synth-partner-share` | bucket policy: account 210987654321 (its root) may `s3:GetObject`; blocked, versioned, logged, AES256 | AWS-ACCESS-002 |
| bucket `ds-synth-finance` | bucket policy: explicit Deny `s3:*` on user `ds-synth-admin`; otherwise tidy | none |
| bucket `ds-synth-kms-vault` | SSE-KMS with the vault key; otherwise tidy | none |
| bucket `ds-synth-private-records` (changed) | now SSE-KMS with the real records key (v1 names a key that does not exist) | none |
| user `ds-synth-dev` | may `sts:AssumeRole` on `ds-synth-report-reader` only | none |
| role `ds-synth-report-reader` | trusts `ds-synth-dev`; `s3:GetObject` on partner-share | none (the role chain) |
| role `ds-synth-bounded` | `s3:GetObject`/`PutObject` on `*`, boundary `ds-synth-no-s3-boundary` (`Allow NotAction s3:*`) | none (no reach at all) |
| role `ds-synth-vault-reader` | `s3:GetObject` on kms-vault, no way to decrypt | none (no reach) |
| role `ds-synth-auditor` (changed) | boundary `ds-synth-read-only-boundary` (`s3:Get*`, `s3:List*`) | none (boundary checked) |
| role `ds-synth-vpn-reader` (changed) | also `kms:Decrypt` on the records key | none (conditional reach) |

25 findings: 8 high, 7 medium, 10 low. The v1 findings stay, except that **AWS-ACCESS-001
replaces AWS-S3-001** on `ds-synth-public-site` (the contract: one finding, the stronger
proof). `ds-synth-public-acl` keeps AWS-S3-001: the engine reads policies, not ACLs, so no
anyone row (and no AWS-ACCESS-001) comes from an ACL. 35 reach rows.

### Answer sheet v2: how the rows were derived

Each row follows the contract's evaluation steps for `s3:GetObject` (read) and
`s3:PutObject` (write) against `arn:aws:s3:::<bucket>/*`. A test
(`backend/tests/unit/cloud/test_inventory_v2.py`) re-derives every row and finding from the
scanned inventory with a small independent reading of those steps and checks it equals
the sheet. The rows that are not obvious:

- **`*` on ds-synth-public-site** (kind anyone) and **`arn:aws:iam::210987654321:root` on
  ds-synth-partner-share** (kind external_account): from the bucket policies alone (step 2:
  cross-account and anyone, bucket policy only). `limits.boundary` is `none` for them (a
  boundary belongs to an identity of this account) and their confidence is `effective`.
- **ds-synth-admin** reaches 7 of the 8 buckets: not ds-synth-finance (the bucket policy's
  explicit Deny, step 1). It reads ds-synth-kms-vault because the vault key policy names it,
  and ds-synth-private-records because the records key delegates to the account root and
  AdministratorAccess allows `kms:Decrypt` (step 3).
- **ds-synth-data-pipeline** (`s3:*`, no KMS permission): read+write on the 6 buckets
  without a customer key; on ds-synth-private-records and ds-synth-kms-vault read is
  dropped for KMS (step 3) and the write-only row stays.
- **The service-linked role** (`*` on `*`): like the admin, but ds-synth-finance is not
  denied to it, and on ds-synth-kms-vault read is dropped (the vault key neither names it
  nor delegates to the account root); write stays.
- **ds-synth-auditor**: read on the 6 buckets other than ds-synth-private-records (its own
  identity Deny) and ds-synth-kms-vault (no `kms:Decrypt`, no write: no row at all).
  `limits.boundary` is `checked` (its boundary allows `s3:Get*`).
- **ds-synth-vpn-reader**: read on ds-synth-private-records, `decision: conditional` and
  `confidence: inferred`, because the deciding GetObject statement has a Condition (step
  6); `limits.kms` `checked` (its own `kms:Decrypt`, counted through the root delegation).
- **ds-synth-dev**: read on ds-synth-partner-share through the role chain (step 4): its
  policy allows `sts:AssumeRole` on ds-synth-report-reader, whose trust names the user.
  `via` = `["identity_policy", "assumed_role:arn:aws:iam::123456789012:role/ds-synth-report-reader"]`.
- **No rows:** ds-synth-bounded (boundary allows no s3 action, step 2), ds-synth-vault-reader
  (no `kms:Decrypt`), ds-synth-open-trust, ds-synth-partner, ds-synth-partner-safe (no
  policies). ds-synth-open-trust trusts `"AWS": "*"`, so the admin and the service-linked
  role could assume it, but it reaches nothing.

Conventions the contract leaves open, written into the sheet as `reach_conventions` (the
engine should match them, or the sheet should be changed together with it):

- A bucket policy `Principal: "*"` gives **one** row with principal `*`; it is not expanded
  into a row per identity, and not added to the `via` of identities that reach the bucket
  through their own policies.
- `via`: grant sources first (`identity_policy` before `bucket_policy`), then one
  `assumed_role:<role ARN>` per hop in hop order.
- `policy_keys`: the inventory keys of the policies that grant the S3 action, plus the keys
  that allow each `sts:AssumeRole` hop; a bucket policy grant is `bucket/<name>/policy`.
  Boundaries, SCPs and key policies are limits, not grants, and are not listed.
- `limits.kms` is `checked` on every row of a bucket encrypted with a customer key, and
  only read needs `kms:Decrypt` (write is not KMS-checked).
- AWS-CT-001's subject is the account, as `arn:aws:iam::123456789012:root` (like
  AWS-ROOT-001).
- KMS key IDs are random in moto, so key findings name the key by `subject_alias` and
  `resolved_answer_sheet(inventory)` fills in `subject_arn`.

### What moto cannot simulate in version 2

| Gap | What moto does | How it is handled |
|---|---|---|
| User permissions boundary | `GetUser` never returns `PermissionsBoundary` (and `PutUserPermissionsBoundary` is not implemented) | the synthetic users have no boundary; `test_iam.py` injects one with `patch_response(..., "GetUser", ...)` |
| AWS managed KMS keys | `ListKeys` does not list them (their `alias/aws/*` aliases are listed) | `test_kms.py` turns a key into one with `patch_response(..., "DescribeKey", ...)` |
| Trail without event selectors | `GetEventSelectors` answers empty lists where AWS answers its default selector | the scanner treats "no selectors and no custom selectors" as AWS's default (management events); the synthetic trail sets selectors explicitly |
| SCP evaluation | moto stores SCPs but never applies them | not needed by the account (`organization: null`); `test_organizations.py` builds an organization, OUs and SCPs and checks what the scanner reads |
| Organizations in a member account | moto's caller is always the management account | `deny_operation(..., "ListPolicies", code="AccessDeniedException")` and `patch_response(..., "DescribeOrganization", ...)` |
| Region opt-in | moto lists some regions as `not-opted-in` | left out, as in AWS; `test_regions.py` also patches an `opted-in` one |
| KMS and RDS refusals, unsupported rotation | moto allows every call | `deny_operation(..., region=..., code=...)` |
