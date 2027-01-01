// Test data in the shape of the cloud accounts API (docs/product/features/aws-scanner-v1.md).
// Access key IDs appear as their last 4 characters only, as the API sends them.

import type {
  CloudAccountOut,
  CloudBucket,
  CloudDatabase,
  CloudFinding,
  CloudIdentity,
  CloudInventory,
  CloudKey,
  CloudTrail,
  ReachLimits,
  ReachRow,
  ScanJobOut,
} from "@/lib/types";

export const ORG = "11111111-1111-1111-1111-111111111111";
export const ACCOUNT = "44444444-4444-4444-4444-444444444444";
export const AWS_ID = "123456789012";
export const SCAN = "55555555-5555-5555-5555-555555555555";

const base = `/api/v1/organizations/${ORG}`;
export const accountsPath = `${base}/cloud-accounts`;
export const accountPath = `${accountsPath}/${ACCOUNT}`;
export const verifyPath = `${accountPath}/verify`;
export const scansPath = `${accountPath}/scans`;
export const inventoryPath = `${accountPath}/inventory`;
export const scanPath = (id = SCAN) => `${base}/scans/${id}`;
export const accessPath = (bucketArn: string) =>
  `${accountPath}/access?${new URLSearchParams({ bucket_arn: bucketArn }).toString()}`;

const now = Date.now();
export const minutesAgo = (m: number) => new Date(now - m * 60_000).toISOString();
export const hoursFromNow = (h: number) => new Date(now + h * 3_600_000).toISOString();
export const daysAgo = (d: number) => minutesAgo(d * 24 * 60);

export const trustPolicy = {
  Version: "2012-10-17",
  Statement: [
    {
      Effect: "Allow",
      Principal: { AWS: "arn:aws:iam::999999999999:role/datashield-scanner" },
      Action: "sts:AssumeRole",
      Condition: { StringEquals: { "sts:ExternalId": "ds-0123456789abcdef0123456789abcdef" } },
    },
  ],
};

export const permissionsPolicy = {
  Version: "2012-10-17",
  Statement: [{ Effect: "Allow", Action: ["s3:GetBucketPolicy", "iam:List*"], Resource: "*" }],
};

export const cloudformationYaml = "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  DataShieldReadOnly:\n    Type: AWS::IAM::Role\n";

export const pendingAccount: CloudAccountOut = {
  id: ACCOUNT,
  provider: "aws",
  account_id: AWS_ID,
  name: "Production",
  role_arn: null,
  external_id: "ds-0123456789abcdef0123456789abcdef",
  status: "pending",
  last_verified_at: null,
  last_verify_error: null,
  coverage: null,
  created_at: minutesAgo(5),
  last_scan: null,
  setup: {
    role_name: "DataShieldReadOnly",
    trust_policy: trustPolicy,
    permissions_policy: permissionsPolicy,
    cloudformation_yaml: cloudformationYaml,
  },
};

export const ROLE_ARN = `arn:aws:iam::${AWS_ID}:role/DataShieldReadOnly`;

export const verifiedAccount: CloudAccountOut = {
  ...pendingAccount,
  role_arn: ROLE_ARN,
  status: "verified",
  last_verified_at: minutesAgo(1),
  coverage: [
    { permission: "s3:GetBucketPolicy", status: "ok", feature: "Public bucket check" },
    { permission: "iam:GenerateCredentialReport", status: "denied", feature: "Access key and MFA checks" },
  ],
};

export const failedAccount: CloudAccountOut = {
  ...pendingAccount,
  role_arn: ROLE_ARN,
  status: "failed",
  last_verified_at: minutesAgo(1),
  last_verify_error: "AccessDenied on AssumeRole: check the trust policy and the external ID.",
  coverage: [],
};

export const queuedScan: ScanJobOut = {
  id: SCAN,
  cloud_account_id: ACCOUNT,
  status: "queued",
  created_at: minutesAgo(0),
  started_at: null,
  finished_at: null,
  progress: null,
  summary: null,
  error: null,
};

export const runningScan: ScanJobOut = {
  ...queuedScan,
  status: "running",
  started_at: minutesAgo(0),
  progress: { stage: "IAM users" },
};

export const finishedScan: ScanJobOut = {
  ...runningScan,
  status: "succeeded",
  finished_at: minutesAgo(0),
  progress: null,
  summary: { buckets: 2, users: 1, roles: 1, findings: { high: 2, medium: 1, low: 2 } },
};

export const scannedAccount: CloudAccountOut = {
  ...verifiedAccount,
  last_scan: { ...finishedScan, finished_at: minutesAgo(30) },
};

const publicBucket: CloudBucket = {
  id: "b-1",
  name: "acme-public-assets",
  arn: "arn:aws:s3:::acme-public-assets",
  region: "ap-south-1",
  attributes: {
    region: "ap-south-1",
    public_access_block: {
      block_public_acls: false,
      ignore_public_acls: false,
      block_public_policy: false,
      restrict_public_buckets: false,
    },
    policy_is_public: true,
    acl_public: false,
    encryption: { algorithm: "AES256", kms_key_id: null },
    versioning: "Suspended",
    logging_enabled: false,
    tags: {},
  },
  open_findings: { high: 1, medium: 0, low: 2 },
  reachable_by: [],
};

const dataBucket: CloudBucket = {
  id: "b-2",
  name: "acme-data",
  arn: "arn:aws:s3:::acme-data",
  region: "us-east-1",
  attributes: {
    region: "us-east-1",
    public_access_block: {
      block_public_acls: true,
      ignore_public_acls: true,
      block_public_policy: true,
      restrict_public_buckets: true,
    },
    policy_is_public: false,
    acl_public: false,
    encryption: { algorithm: "aws:kms", kms_key_id: "arn:aws:kms:us-east-1:123456789012:key/abc" },
    versioning: "Enabled",
    logging_enabled: true,
    tags: { env: "prod" },
  },
  open_findings: { high: 0, medium: 0, low: 0 },
  reachable_by: [
    { accessor_id: "i-1", name: "ci-bot", type: "aws_iam_user", can_read: true, can_write: true, conditional: false },
    { accessor_id: "i-2", name: "app", type: "aws_iam_role", can_read: true, can_write: false, conditional: true },
  ],
};

const ciBot: CloudIdentity = {
  id: "i-1",
  name: "ci-bot",
  arn: `arn:aws:iam::${AWS_ID}:user/ci-bot`,
  type: "aws_iam_user",
  attributes: {
    mfa_active: false,
    password_enabled: true,
    password_last_used_at: daysAgo(3),
    access_keys: [{ key_id_last4: "WXYZ", status: "Active", created_at: daysAgo(120), last_used_at: null }],
    is_admin: true,
    attached_policy_names: ["AdministratorAccess"],
  },
  open_findings: { high: 1, medium: 2, low: 0 },
  can_reach_buckets: 2,
};

const appRole: CloudIdentity = {
  id: "i-2",
  name: "app",
  arn: `arn:aws:iam::${AWS_ID}:role/app`,
  type: "aws_iam_role",
  attributes: { last_used_at: minutesAgo(120), is_admin: false, service_linked: false },
  open_findings: { high: 0, medium: 0, low: 0 },
  can_reach_buckets: 1,
};

const finding = (f: Partial<CloudFinding> & Pick<CloudFinding, "id" | "rule_id" | "title" | "severity">): CloudFinding => ({
  status: "open",
  subject_arn: ciBot.arn,
  details: null,
  fix: "",
  first_seen_at: daysAgo(1),
  last_seen_at: minutesAgo(30),
  ...f,
});

export const cloudFindings: CloudFinding[] = [
  finding({
    id: "cf-1",
    rule_id: "AWS-IAM-003",
    title: "Unused access key",
    severity: "medium",
    details: { key_id_last4: "WXYZ", created_at: "2026-09-01", last_used_at: null },
    fix: "Deactivate the key, then delete it once nothing breaks.",
  }),
  finding({
    id: "cf-2",
    rule_id: "AWS-S3-001",
    title: "Bucket is public",
    severity: "high",
    subject_arn: publicBucket.arn,
    details: { policy_is_public: true, block_public_policy: false },
    fix: "Turn on Block Public Access for the bucket.",
  }),
  finding({
    id: "cf-3",
    rule_id: "AWS-IAM-001",
    title: "Full admin access",
    severity: "high",
    details: { summary: "AdministratorAccess is attached to the user" },
    fix: "Replace AdministratorAccess with a policy that grants only what ci-bot needs.",
  }),
  finding({
    id: "cf-4",
    rule_id: "AWS-S3-003",
    title: "Versioning off",
    severity: "low",
    subject_arn: publicBucket.arn,
    fix: "Turn on versioning.",
  }),
  finding({
    id: "cf-5",
    rule_id: "AWS-IAM-005",
    title: "Console user without MFA",
    severity: "medium",
    fix: "Turn on MFA for ci-bot.",
  }),
  finding({
    id: "cf-6",
    rule_id: "AWS-S3-004",
    title: "Access logging off",
    severity: "low",
    subject_arn: publicBucket.arn,
    fix: "Turn on server access logging.",
  }),
  finding({
    id: "cf-7",
    rule_id: "AWS-IAM-004",
    title: "Old access key",
    severity: "high",
    status: "resolved",
    fix: "Rotate the key.",
  }),
];

export const inventory: CloudInventory = {
  buckets: [publicBucket, dataBucket],
  identities: [ciBot, appRole],
  findings: cloudFindings,
  counts: { buckets: 2, identities: 2, findings: { high: 2, medium: 2, low: 2 } },
};

export const emptyInventory: CloudInventory = {
  buckets: [],
  identities: [],
  findings: [],
  counts: { buckets: 0, identities: 0, findings: { high: 0, medium: 0, low: 0 } },
};

// ------------------------------------------------------------------ wave 2
// docs/product/features/wave-2-contract.md: schedule, scan diff, effective access, RDS, KMS,
// CloudTrail.

export const v2Account: CloudAccountOut = {
  ...scannedAccount,
  scan_schedule: "daily",
  next_scan_at: hoursFromNow(5),
  policy_version: 2,
  last_scan: { ...scannedAccount.last_scan!, trigger: "schedule", diff: { new_findings: 3, resolved_findings: 2, new_assets: 1, missing_assets: 0 } },
};

/** Connected with the v1 policy: the setup now returns the v2 templates. */
export const v1PolicyAccount: CloudAccountOut = {
  ...v2Account,
  policy_version: 1,
  setup: {
    ...v2Account.setup,
    permissions_policy: {
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: ["rds:DescribeDBInstances", "kms:GetKeyPolicy"], Resource: "*" }],
    },
    cloudformation_yaml: "AWSTemplateFormatVersion: '2010-09-09'\n# policy v2\n",
  },
};

export const scanHistory: ScanJobOut[] = [
  {
    ...finishedScan,
    id: "scan-old",
    created_at: daysAgo(2),
    finished_at: daysAgo(2),
    trigger: "manual",
    diff: null, // the first scan has nothing to compare with
  },
  {
    ...finishedScan,
    id: "scan-new",
    created_at: minutesAgo(40),
    finished_at: minutesAgo(30),
    trigger: "schedule",
    diff: { new_findings: 3, resolved_findings: 2, new_assets: 1, missing_assets: 0 },
  },
  {
    ...finishedScan,
    id: "scan-mid",
    status: "partial",
    created_at: daysAgo(1),
    finished_at: daysAgo(1),
    trigger: "schedule",
    diff: { new_findings: 0, resolved_findings: 0, new_assets: 0, missing_assets: 0 },
  },
];

const limitsNoOrg: ReachLimits = { boundary: "none", scp: "not_available", kms: "not_needed", bucket_policy_deny: "checked" };
const limitsKms: ReachLimits = { boundary: "checked", scp: "not_available", kms: "checked", bucket_policy_deny: "checked" };

export const DEPLOY_ROLE_ARN = `arn:aws:iam::${AWS_ID}:role/deploy`;

const reportsBucket: CloudBucket = {
  id: "b-3",
  name: "acme-reports",
  arn: "arn:aws:s3:::acme-reports",
  region: "ap-south-1",
  attributes: { ...dataBucket.attributes, region: "ap-south-1" },
  open_findings: { high: 1, medium: 1, low: 0 },
  reachable_by: [
    {
      accessor_id: "i-any",
      name: "*",
      type: "aws_anyone",
      can_read: true,
      can_write: false,
      conditional: false,
      principal_kind: "anyone",
      via: ["bucket_policy"],
      decision: "allowed",
      confidence: "inferred",
      limits: limitsNoOrg,
    },
    {
      accessor_id: "i-ext",
      name: "Account 210987654321",
      type: "aws_external_account",
      can_read: true,
      can_write: false,
      conditional: false,
      principal_kind: "external_account",
      via: ["bucket_policy"],
      decision: "allowed",
      confidence: "inferred",
      limits: limitsNoOrg,
    },
    {
      accessor_id: "i-1",
      name: "ci-bot",
      type: "aws_iam_user",
      can_read: true,
      can_write: true,
      conditional: false,
      principal_kind: "user",
      via: [`assumed_role:${DEPLOY_ROLE_ARN}`, "identity_policy"],
      decision: "allowed",
      confidence: "inferred",
      limits: limitsKms,
    },
    {
      accessor_id: "i-svc",
      name: "logging.s3.amazonaws.com",
      type: "aws_service",
      can_read: false,
      can_write: true,
      conditional: true,
      principal_kind: "aws_service",
      via: ["bucket_policy"],
      decision: "conditional",
      confidence: "inferred",
      limits: limitsNoOrg,
    },
  ],
};

export const reportsReach: ReachRow[] = [
  {
    principal_arn: "*",
    principal_kind: "anyone",
    bucket_arn: reportsBucket.arn,
    can_read: true,
    can_write: false,
    decision: "allowed",
    via: ["bucket_policy"],
    policy_keys: ["bucket/acme-reports/PublicRead"],
    limits: limitsNoOrg,
    confidence: "inferred",
  },
  {
    principal_arn: "arn:aws:iam::210987654321:root",
    principal_kind: "external_account",
    bucket_arn: reportsBucket.arn,
    can_read: true,
    can_write: false,
    decision: "allowed",
    via: ["bucket_policy"],
    policy_keys: ["bucket/acme-reports/PartnerRead"],
    limits: limitsNoOrg,
    confidence: "inferred",
  },
  {
    principal_arn: ciBot.arn,
    principal_kind: "user",
    bucket_arn: reportsBucket.arn,
    can_read: true,
    can_write: true,
    decision: "allowed",
    via: [`assumed_role:${DEPLOY_ROLE_ARN}`, "identity_policy"],
    policy_keys: ["user/ci-bot/assume-deploy", "role/deploy/reports-rw"],
    limits: limitsKms,
    confidence: "inferred",
  },
];

const publicDb: CloudDatabase = {
  id: "db-1",
  name: "orders-db",
  arn: `arn:aws:rds:ap-south-1:${AWS_ID}:db:orders-db`,
  region: "ap-south-1",
  attributes: {
    region: "ap-south-1",
    engine: "postgres",
    publicly_accessible: true,
    storage_encrypted: false,
    kms_key_arn: null,
    backup_retention_days: 0,
    deletion_protection: false,
    iam_auth_enabled: false,
    tags: {},
  },
  open_findings: { high: 1, medium: 2, low: 0 },
};

const privateDb: CloudDatabase = {
  id: "db-2",
  name: "analytics",
  arn: `arn:aws:rds:us-east-1:${AWS_ID}:db:analytics`,
  region: "us-east-1",
  attributes: { engine: "mysql", publicly_accessible: false, storage_encrypted: true, backup_retention_days: 7, deletion_protection: true },
  open_findings: { high: 0, medium: 0, low: 0 },
};

const openKey: CloudKey = {
  id: "k-1",
  name: "alias/app",
  arn: `arn:aws:kms:ap-south-1:${AWS_ID}:key/1111`,
  region: "ap-south-1",
  attributes: {
    manager: "CUSTOMER",
    state: "Enabled",
    rotation_enabled: false,
    aliases: ["alias/app"],
    policy_summary: { principals: ["*"], has_conditions: false },
  },
  open_findings: { high: 1, medium: 0, low: 1 },
};

const awsKey: CloudKey = {
  id: "k-2",
  name: "alias/aws/s3",
  arn: `arn:aws:kms:ap-south-1:${AWS_ID}:key/2222`,
  region: "ap-south-1",
  attributes: { manager: "AWS", state: "Enabled", rotation_enabled: null, aliases: ["alias/aws/s3"], policy_summary: null },
  open_findings: { high: 0, medium: 0, low: 0 },
};

const mainTrail: CloudTrail = {
  id: "t-1",
  name: "main",
  arn: `arn:aws:cloudtrail:us-east-1:${AWS_ID}:trail/main`,
  region: "us-east-1",
  attributes: {
    home_region: "us-east-1",
    is_multi_region: false,
    is_logging: true,
    log_file_validation: false,
    kms_key_arn: null,
    s3_bucket_name: "trail-logs",
    has_management_events: true,
  },
  open_findings: { high: 0, medium: 0, low: 1 },
};

export const v2Findings: CloudFinding[] = [
  ...cloudFindings,
  finding({
    id: "cf-10",
    rule_id: "AWS-RDS-001",
    title: "Database reachable from the internet",
    severity: "high",
    subject_arn: publicDb.arn,
    fix: "Turn off public access for the database.",
  }),
  finding({
    id: "cf-11",
    rule_id: "AWS-KMS-002",
    title: "Key usable by anyone",
    severity: "high",
    subject_arn: openKey.arn,
    fix: "Remove the statement that allows everyone.",
  }),
  finding({
    id: "cf-12",
    rule_id: "AWS-CT-001",
    title: "No trail records all regions",
    severity: "high",
    subject_arn: `arn:aws:iam::${AWS_ID}:root`,
    fix: "Create a multi-region trail.",
  }),
  finding({
    id: "cf-13",
    rule_id: "AWS-ACCESS-002",
    title: "Bucket readable by another AWS account",
    severity: "medium",
    subject_arn: reportsBucket.arn,
    details: { principal: "arn:aws:iam::210987654321:root" },
    fix: "Remove the other account from the bucket policy if it shouldn't read it.",
  }),
];

export const v2Inventory: CloudInventory = {
  buckets: [publicBucket, dataBucket, reportsBucket],
  identities: [ciBot, appRole],
  findings: v2Findings,
  counts: { buckets: 3, identities: 2, findings: { high: 5, medium: 3, low: 2 } },
  databases: [publicDb, privateDb],
  keys: [openKey, awsKey],
  trails: [mainTrail],
};

/** A wave 2 backend's inventory for an account whose role still has policy v1. */
export const v2InventoryOldRole: CloudInventory = { ...inventory, databases: [], keys: [], trails: [] };
