"use client";

import { FindingsView } from "@/features/findings/FindingsView";
import { useCurrentOrg } from "@/features/orgs/OrgShell";

export default function FindingsPage() {
  const org = useCurrentOrg();
  if (!org) return null; // OrgShell renders loading / not-found states
  return <FindingsView orgId={org.id} />;
}
