"use client";

import { DevicesView } from "@/features/devices/DevicesView";
import { useCurrentOrg } from "@/features/orgs/OrgShell";

export default function DevicesPage() {
  const org = useCurrentOrg();
  if (!org) return null; // OrgShell renders loading / not-found states
  return <DevicesView orgId={org.id} role={org.role} />;
}
