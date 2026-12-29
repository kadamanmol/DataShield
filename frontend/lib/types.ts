// Shapes returned by the DataShield control plane API (backend/app/*/schemas.py).

export type Role = "owner" | "admin" | "analyst" | "viewer";

export interface TokenResponse {
  access_token: string;
  token_type: string;
  expires_in: number; // seconds
}

export interface Organization {
  id: string;
  name: string;
  slug: string;
  is_synthetic: boolean;
  role: Role; // the caller's role in this organization
}

export interface Device {
  id: string;
  name: string;
  platform: string;
  os_version: string | null;
  agent_version: string | null;
  status: "active" | "revoked" | string;
  enrolled_at: string;
  last_seen_at: string | null;
  revoked_at: string | null;
}

export interface EnrollmentToken {
  id: string;
  token: string; // shown once; the server keeps only its hash
  expires_at: string;
}

export interface ErrorDetail {
  field: string;
  message: string;
  type?: string;
}

export const ADMIN_ROLES: readonly Role[] = ["owner", "admin"];

export function canManageDevices(role: Role | null | undefined): boolean {
  return role != null && ADMIN_ROLES.includes(role);
}
