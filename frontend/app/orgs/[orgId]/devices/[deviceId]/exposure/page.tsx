"use client";

import { useParams } from "next/navigation";

import { DeviceExposureView } from "@/features/exposure/DeviceExposureView";
import { useCurrentOrg } from "@/features/orgs/OrgShell";

export default function DeviceExposurePage() {
  const org = useCurrentOrg();
  const { deviceId } = useParams<{ deviceId: string }>();
  if (!org || !deviceId) return null; // OrgShell renders loading / not-found states
  return <DeviceExposureView orgId={org.id} deviceId={deviceId} />;
}
