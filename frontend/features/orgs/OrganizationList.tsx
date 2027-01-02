"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect } from "react";

import { useOrganizations } from "@/hooks/useOrganizations";

import { SyntheticBadge } from "./SyntheticBadge";

/** /orgs: pick an organization. With exactly one, go straight to its devices. */
export function OrganizationList() {
  const { organizations, error } = useOrganizations();
  const router = useRouter();
  const only = organizations?.length === 1 ? organizations[0] : null;

  useEffect(() => {
    if (only) router.replace(`/orgs/${encodeURIComponent(only.id)}/overview`);
  }, [only, router]);

  if (error) {
    return (
      <p className="alert alert-error" role="alert">
        {error}
      </p>
    );
  }
  if (organizations === null || only) {
    return (
      <p className="muted" role="status">
        Loading organizations…
      </p>
    );
  }
  return (
    <section className="narrow">
      <h1>Choose an organization</h1>
      {organizations.length === 0 ? (
        <p>
          You aren&apos;t a member of any organization yet. Ask an organization owner or admin to
          add you.
        </p>
      ) : (
        <ul className="org-list">
          {organizations.map((o) => (
            <li key={o.id}>
              <Link href={`/orgs/${encodeURIComponent(o.id)}/overview`} className="org-link">
                <span className="org-name">{o.name}</span>
                <span className="muted small">Your role: {o.role}</span>
                {o.is_synthetic && <SyntheticBadge />}
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
