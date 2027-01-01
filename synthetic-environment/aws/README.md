# Synthetic AWS account (AWS scanner v1)

A fabricated AWS account built inside [moto](https://github.com/getmoto/moto), so the AWS
scanner (`backend/app/cloud/aws/`), the cloud rules, the worker and the Cloud page can all be
tested against the same account without touching real AWS. Nothing here is a real
account, bucket, user or credential.

- `build_account.py`: builds the account, scans it, fills what moto cannot simulate.
- `answer_sheet.json`: the rule hits (`findings`), the rules that must **not** fire
  (`must_not_fire`) and the exact `reach` rows the inventory must produce.

## Use

```python
from build_account import ACCOUNT_ID, synthetic_account, fill_unsimulated, synthetic_inventory
from app.cloud.aws import scan

with synthetic_account() as session:          # moto mock (with AWS managed policies) + account
    inventory = fill_unsimulated(scan(session, ACCOUNT_ID))

inventory = synthetic_inventory()             # the same in one call
```

`synthetic-environment` is not a package (the hyphen): load the file by path, as
`backend/tests/unit/cloud/synthetic.py` does. From the command line:

```sh
cd backend && python3 ../synthetic-environment/aws/build_account.py > /tmp/inventory.json
```

Needs `boto3` and `moto[s3,iam,sts]` (the backend's dev install). `build_account()` must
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
