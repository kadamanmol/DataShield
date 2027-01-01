"use client";

import { CloudAccountsView } from "@/features/cloud/CloudAccountsView";
import { useCurrentOrg } from "@/features/orgs/OrgShell";

export default function CloudPage() {
  const org = useCurrentOrg();
  if (!org) return null; // OrgShell renders loading / not-found states
  return <CloudAccountsView orgId={org.id} role={org.role} />;
}
