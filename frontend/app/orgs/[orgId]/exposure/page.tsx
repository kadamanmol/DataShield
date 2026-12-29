"use client";

import { ExposureOverview } from "@/features/exposure/ExposureOverview";
import { useCurrentOrg } from "@/features/orgs/OrgShell";

export default function ExposurePage() {
  const org = useCurrentOrg();
  if (!org) return null; // OrgShell renders loading / not-found states
  return <ExposureOverview orgId={org.id} />;
}
