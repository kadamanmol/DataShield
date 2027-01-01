"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { createContext, useContext, useId } from "react";

import { useOrganizations } from "@/hooks/useOrganizations";
import type { Organization } from "@/lib/types";

import { SyntheticBadge } from "./SyntheticBadge";

/** Exported for tests that render a page part without the whole shell. */
export const CurrentOrgContext = createContext<Organization | null>(null);

/** The organization picked in the URL (/orgs/[orgId]/...), with the caller's role. */
export function useCurrentOrg(): Organization | null {
  return useContext(CurrentOrgContext);
}

/** Wraps every /orgs/[orgId] page: organization switcher plus the current org in context. */
export function OrgShell({ orgId, children }: { orgId: string; children: React.ReactNode }) {
  const { organizations, error } = useOrganizations();
  const router = useRouter();
  const pathname = usePathname() ?? "";
  const selectId = useId();

  if (error) {
    return (
      <p className="alert alert-error" role="alert">
        {error}
      </p>
    );
  }
  if (organizations === null) {
    return (
      <p className="muted" role="status">
        Loading…
      </p>
    );
  }
  const current = organizations.find((o) => o.id === orgId) ?? null;
  if (!current) {
    return (
      <section className="narrow">
        <h1>Organization not found</h1>
        <p>
          It doesn&apos;t exist or you aren&apos;t a member. <Link href="/orgs">Choose another organization</Link>.
        </p>
      </section>
    );
  }

  return (
    <CurrentOrgContext.Provider value={current}>
      <div className="org-bar">
        <label htmlFor={selectId} className="field-label">
          Organization
        </label>
        <select
          id={selectId}
          value={current.id}
          onChange={(e) => router.push(`/orgs/${encodeURIComponent(e.target.value)}/${section(pathname)}`)}
        >
          {organizations.map((o) => (
            <option key={o.id} value={o.id}>
              {o.name}
              {o.is_synthetic ? " (synthetic)" : ""}
            </option>
          ))}
        </select>
        <span className="muted small">Your role: {current.role}</span>
        {current.is_synthetic && <SyntheticBadge />}
      </div>
      <OrgNav orgId={current.id} pathname={pathname} />
      {children}
    </CurrentOrgContext.Provider>
  );
}

/** Exposure pages: /orgs/[orgId]/exposure and a device's /orgs/[orgId]/devices/[deviceId]/exposure. */
function isExposurePath(pathname: string): boolean {
  return /\/exposure\/?$/.test(pathname);
}

/** Cloud pages: /orgs/[orgId]/cloud and an account's /orgs/[orgId]/cloud/[accountId]. */
function isCloudPath(pathname: string): boolean {
  return /^\/orgs\/[^/]+\/cloud(\/|$)/.test(pathname);
}

/** The Fix queue: /orgs/[orgId]/fixes. */
function isFixesPath(pathname: string): boolean {
  return /^\/orgs\/[^/]+\/fixes(\/|$)/.test(pathname);
}

/** The top-level section of the current page, kept when switching organization. */
function section(pathname: string): "devices" | "exposure" | "cloud" | "fixes" {
  if (isCloudPath(pathname)) return "cloud";
  if (isFixesPath(pathname)) return "fixes";
  return isExposurePath(pathname) ? "exposure" : "devices";
}

function OrgNav({ orgId, pathname }: { orgId: string; pathname: string }) {
  const base = `/orgs/${encodeURIComponent(orgId)}`;
  // A device's exposure view lives under /devices/... but belongs to the exposure section.
  const current = section(pathname);
  const links = [
    { href: `${base}/devices`, label: "Devices", current: current === "devices" },
    { href: `${base}/exposure`, label: "What your AI can reach", current: current === "exposure" },
    { href: `${base}/cloud`, label: "Cloud", current: current === "cloud" },
    { href: `${base}/fixes`, label: "Fix queue", current: current === "fixes" },
  ];
  return (
    <nav aria-label="Organization sections" className="org-nav">
      <ul>
        {links.map((l) => (
          <li key={l.href}>
            <Link href={l.href} aria-current={l.current ? "page" : undefined}>
              {l.label}
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}
