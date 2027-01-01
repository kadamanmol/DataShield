// Test data in the shape of the cloud accounts API (docs/product/features/aws-scanner-v1.md).
// Access key IDs appear as their last 4 characters only, as the API sends them.

import type {
  CloudAccountOut,
  CloudBucket,
  CloudFinding,
  CloudIdentity,
  CloudInventory,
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

const now = Date.now();
export const minutesAgo = (m: number) => new Date(now - m * 60_000).toISOString();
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
