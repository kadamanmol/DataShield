"use client";

import { FixQueueView } from "@/features/fixes/FixQueueView";
import { useCurrentOrg } from "@/features/orgs/OrgShell";

export default function FixQueuePage() {
  const org = useCurrentOrg();
  if (!org) return null; // OrgShell renders loading / not-found states
  return <FixQueueView orgId={org.id} />;
}
