"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { createContext, useContext, useEffect, useId, useRef, useState } from "react";

import { Icon, type IconName } from "@/components/Icon";
import { SignOutButton } from "@/components/SignOutButton";
import { useOrganizations } from "@/hooks/useOrganizations";
import type { Organization } from "@/lib/types";

import { SyntheticBadge } from "./SyntheticBadge";

/** Exported for tests that render a page part without the whole shell. */
export const CurrentOrgContext = createContext<Organization | null>(null);

/** The organization picked in the URL (/orgs/[orgId]/...), with the caller's role. */
export function useCurrentOrg(): Organization | null {
  return useContext(CurrentOrgContext);
}

/** Wraps every /orgs/[orgId] page: the sidebar plus the current org in context. */
export function OrgShell({ orgId, children }: { orgId: string; children: React.ReactNode }) {
  const { organizations, error } = useOrganizations();
  const pathname = usePathname() ?? "";

  if (error) {
    return (
      <main id="main" className="solo">
        <p className="alert alert-error" role="alert">
          {error}
        </p>
      </main>
    );
  }
  if (organizations === null) {
    return (
      <main id="main" className="solo">
        <p className="muted" role="status">
          Loading…
        </p>
      </main>
    );
  }
  const current = organizations.find((o) => o.id === orgId) ?? null;
  if (!current) {
    return (
      <main id="main" className="solo">
        <h1>Organization not found</h1>
        <p>
          It doesn&apos;t exist or you aren&apos;t a member. <Link href="/orgs">Choose another organization</Link>.
        </p>
      </main>
    );
  }

  return (
    <CurrentOrgContext.Provider value={current}>
      <div className="side">
        <Link href={`/orgs/${encodeURIComponent(current.id)}/overview`} className="side-brand">
          <Icon name="shield" size={24} />
          <span className="side-label">DataShield</span>
        </Link>
        <OrgNav orgId={current.id} section={sectionOf(pathname)} />
        <Account organizations={organizations} current={current} section={sectionOf(pathname)} />
      </div>
      <main id="main" className="main">
        {children}
      </main>
    </CurrentOrgContext.Provider>
  );
}

const SECTIONS: { section: string; label: string; icon: IconName }[] = [
  { section: "overview", label: "Overview", icon: "overview" },
  { section: "exposure", label: "AI access", icon: "access" },
  { section: "findings", label: "Findings", icon: "findings" },
  { section: "fixes", label: "Fix queue", icon: "fixes" },
  { section: "devices", label: "Devices", icon: "devices" },
  { section: "cloud", label: "Cloud", icon: "cloud" },
  { section: "activity", label: "AI activity", icon: "activity" },
];

/** The section a page belongs to, kept when switching organization. */
function sectionOf(pathname: string): string {
  // A device's exposure page, /orgs/[orgId]/devices/[deviceId]/exposure, is part of AI access.
  if (/\/exposure\/?$/.test(pathname)) return "exposure";
  const first = /^\/orgs\/[^/]+\/([^/]+)/.exec(pathname)?.[1];
  return SECTIONS.find((s) => s.section === first)?.section ?? "overview";
}

function OrgNav({ orgId, section }: { orgId: string; section: string }) {
  return (
    <nav aria-label="Organization sections" className="side-nav">
      <ul>
        {SECTIONS.map((s) => (
          <li key={s.section}>
            <Link
              href={`/orgs/${encodeURIComponent(orgId)}/${s.section}`}
              title={s.label}
              aria-current={s.section === section ? "page" : undefined}
            >
              <Icon name={s.icon} />
              <span className="side-label">{s.label}</span>
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}

/** The organization and role at the foot of the sidebar, with a menu to switch or sign out. */
function Account({
  organizations,
  current,
  section,
}: {
  organizations: Organization[];
  current: Organization;
  section: string;
}) {
  const router = useRouter();
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const selectId = useId();
  const menuId = useId();

  useEffect(() => {
    if (!open) return;
    const onPointer = (e: PointerEvent) => {
      if (!box.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("pointerdown", onPointer);
    return () => document.removeEventListener("pointerdown", onPointer);
  }, [open]);

  return (
    <div
      className="account"
      ref={box}
      onKeyDown={(e) => {
        if (e.key !== "Escape" || !open) return;
        setOpen(false);
        button.current?.focus();
      }}
    >
      {open && (
        <div className="account-menu" id={menuId}>
          <label htmlFor={selectId}>Organization</label>
          <select
            id={selectId}
            value={current.id}
            onChange={(e) => {
              setOpen(false);
              router.push(`/orgs/${encodeURIComponent(e.target.value)}/${section}`);
            }}
          >
            {organizations.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name}
                {o.is_synthetic ? " (synthetic)" : ""}
              </option>
            ))}
          </select>
          <p>Your role: {current.role}</p>
          <SignOutButton />
        </div>
      )}
      <button
        type="button"
        ref={button}
        className="account-button"
        title="Organization and account"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        onClick={() => setOpen((v) => !v)}
      >
        <span className="account-icon">
          <Icon name="building" size={22} />
        </span>
        <span className="side-label">
          <span className="account-name">
            {current.name}
            <Icon name="updown" size={15} />
          </span>
          {current.role} {current.is_synthetic && <SyntheticBadge />}
        </span>
      </button>
    </div>
  );
}
