"use client";

import { ActivityView } from "@/features/activity/ActivityView";
import { useCurrentOrg } from "@/features/orgs/OrgShell";

export default function ActivityPage() {
  const org = useCurrentOrg();
  if (!org) return null; // OrgShell renders loading / not-found states
  return <ActivityView orgId={org.id} />;
}
