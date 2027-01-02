"use client";

import { useCurrentOrg } from "@/features/orgs/OrgShell";
import { OverviewView } from "@/features/overview/OverviewView";

export default function OverviewPage() {
  const org = useCurrentOrg();
  if (!org) return null; // OrgShell renders loading / not-found states
  return <OverviewView orgId={org.id} />;
}
