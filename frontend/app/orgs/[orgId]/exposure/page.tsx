"use client";

import { AiAccessView } from "@/features/access/AiAccessView";
import { ExposureOverview } from "@/features/exposure/ExposureOverview";
import { useCurrentOrg } from "@/features/orgs/OrgShell";

export default function ExposurePage() {
  const org = useCurrentOrg();
  if (!org) return null; // OrgShell renders loading / not-found states
  return (
    <>
      <AiAccessView key={org.id} orgId={org.id} orgName={org.name} />
      <ExposureOverview orgId={org.id} embedded />
    </>
  );
}
