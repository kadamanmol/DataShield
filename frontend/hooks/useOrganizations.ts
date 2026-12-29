"use client";

import { useEffect, useState } from "react";

import { ApiError, listOrganizations } from "@/lib/api";
import type { Organization } from "@/lib/types";

export interface OrganizationsState {
  organizations: Organization[] | null; // null while loading
  error: string | null;
}

/** The organizations the signed-in user belongs to, with their role in each. */
export function useOrganizations(): OrganizationsState {
  const [state, setState] = useState<OrganizationsState>({ organizations: null, error: null });

  useEffect(() => {
    const controller = new AbortController();
    listOrganizations(controller.signal)
      .then((organizations) => setState({ organizations, error: null }))
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        if (err instanceof ApiError && err.status === 401) return; // RequireAuth redirects
        setState({
          organizations: null,
          error: err instanceof ApiError ? err.message : "Couldn't load your organizations.",
        });
      });
    return () => controller.abort();
  }, []);

  return state;
}
