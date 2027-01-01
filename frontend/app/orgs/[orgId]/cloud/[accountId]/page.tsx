"use client";

import { useParams } from "next/navigation";

import { CloudAccountView } from "@/features/cloud/CloudAccountView";
import { useCurrentOrg } from "@/features/orgs/OrgShell";

export default function CloudAccountPage() {
  const org = useCurrentOrg();
  const { accountId } = useParams<{ accountId: string }>();
  if (!org || !accountId) return null; // OrgShell renders loading / not-found states
  return <CloudAccountView orgId={org.id} accountId={accountId} role={org.role} />;
}
