// Client for the DataShield control plane API.
//
// The browser calls same-origin /api/*; next.config.ts rewrites that to BACKEND_URL, so the
// backend needs no CORS change. Errors come back as
// {"error": {"code", "message", "request_id", "details"?}} (backend/app/common/errors.py).

import { clearToken, getToken, setToken } from "./auth";
import type {
  CloudAccountCreate,
  CloudAccountOut,
  CloudAccountUpdate,
  CloudInventory,
  CurrentUser,
  DeviceExplanations,
  Device,
  DeviceExposure,
  EnrollmentToken,
  ErrorDetail,
  ExposureDeviceSummary,
  FindingFix,
  FindingStatusFilter,
  McpActivity,
  McpDeviceActivity,
  Member,
  Organization,
  OrgFinding,
  Overview,
  ReachRow,
  RemediationCounts,
  RemediationEvent,
  RemediationList,
  RemediationListFilters,
  RemediationListItem,
  RemediationOut,
  RemediationUpdate,
  ScanJobOut,
  TokenResponse,
  ToolReach,
} from "./types";

export const API_BASE = "/api";

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly requestId: string | null;
  readonly details: ErrorDetail[] | undefined;

  constructor(
    status: number,
    code: string,
    message: string,
    requestId: string | null = null,
    details?: ErrorDetail[],
  ) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.details = details;
  }
}

const FALLBACK_MESSAGES: Record<number, string> = {
  401: "Your session has ended. Please sign in again.",
  403: "You don't have permission to do that.",
  404: "Not found.",
  429: "Too many requests. Please wait a moment and try again.",
};

/** Turn any non-2xx response into an ApiError, using the backend's error envelope if present. */
export async function parseError(response: Response): Promise<ApiError> {
  const requestIdHeader = response.headers.get("x-request-id");
  let body: unknown = null;
  try {
    body = await response.json();
  } catch {
    // not JSON (proxy error page, empty body, ...)
  }
  const envelope =
    body && typeof body === "object" && "error" in body
      ? (body as { error: unknown }).error
      : null;
  if (envelope && typeof envelope === "object") {
    const e = envelope as Record<string, unknown>;
    const message =
      typeof e.message === "string" && e.message
        ? e.message
        : (FALLBACK_MESSAGES[response.status] ?? `Request failed (${response.status})`);
    return new ApiError(
      response.status,
      typeof e.code === "string" ? e.code : "error",
      message,
      typeof e.request_id === "string" ? e.request_id : requestIdHeader,
      Array.isArray(e.details) ? (e.details as ErrorDetail[]) : undefined,
    );
  }
  const message =
    FALLBACK_MESSAGES[response.status] ??
    (response.status >= 500
      ? "The DataShield server had a problem. Please try again."
      : `Request failed (${response.status})`);
  return new ApiError(response.status, "error", message, requestIdHeader);
}

type UnauthorizedHandler = () => void;
let onUnauthorized: UnauthorizedHandler | null = null;

/** Called (after the token is cleared) whenever an authenticated request gets a 401. */
export function setUnauthorizedHandler(handler: UnauthorizedHandler | null): void {
  onUnauthorized = handler;
}

interface RequestOptions {
  method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE";
  body?: unknown;
  /** Send the access token and treat 401 as "signed out" (default true). */
  auth?: boolean;
  signal?: AbortSignal;
}

async function send(path: string, options: RequestOptions): Promise<Response> {
  const { method = "GET", body, auth = true, signal } = options;
  const headers: Record<string, string> = { Accept: "application/json" };
  if (body !== undefined) headers["Content-Type"] = "application/json";

  if (auth) {
    const token = getToken();
    if (!token) {
      clearToken();
      onUnauthorized?.();
      throw new ApiError(401, "unauthorized", FALLBACK_MESSAGES[401]);
    }
    headers.Authorization = `Bearer ${token}`;
  }

  let response: Response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: "same-origin",
      cache: "no-store",
      signal,
    });
  } catch (err) {
    if (err instanceof DOMException && err.name === "AbortError") throw err;
    throw new ApiError(0, "network_error", "Can't reach the DataShield server. Check your connection and try again.");
  }

  if (!response.ok) {
    const error = await parseError(response);
    if (auth && response.status === 401) {
      clearToken();
      onUnauthorized?.();
    }
    throw error;
  }
  return response;
}

export async function apiFetch<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const response = await send(path, options);
  if (response.status === 204) return undefined as T;
  return (await response.json()) as T;
}

/** One page of a list. nextCursor is null on the last page (and with a backend without paging). */
export interface Page<T> {
  items: T[];
  nextCursor: string | null;
}

async function fetchPage<T>(path: string, signal?: AbortSignal, cursor?: string | null): Promise<Page<T>> {
  const query = cursor ? `${path.includes("?") ? "&" : "?"}${new URLSearchParams({ cursor })}` : "";
  const response = await send(`${path}${query}`, { signal });
  const body: unknown = await response.json().catch(() => null);
  if (!Array.isArray(body)) {
    throw new ApiError(response.status, "bad_response", "The server sent an answer this page can't read. Please try again.");
  }
  const items = body.filter((row) => typeof row === "object" && row !== null) as T[];
  return { items, nextCursor: response.headers.get("x-next-cursor") };
}

const seg = (value: string) => encodeURIComponent(value);

// ---------------------------------------------------------------- endpoints

export async function login(email: string, password: string): Promise<void> {
  const res = await apiFetch<TokenResponse>("/v1/auth/login", {
    method: "POST",
    body: { email, password },
    auth: false,
  });
  setToken(res.access_token, res.expires_in);
}

export function logout(): void {
  clearToken(); // access tokens are short-lived JWTs; there is no server-side session to end
}

export function listOrganizations(signal?: AbortSignal): Promise<Organization[]> {
  return apiFetch<Organization[]>("/v1/organizations", { signal });
}

export function listDevices(orgId: string, signal?: AbortSignal, cursor?: string | null): Promise<Page<Device>> {
  return fetchPage<Device>(`/v1/organizations/${seg(orgId)}/devices`, signal, cursor);
}

export function createEnrollmentToken(orgId: string): Promise<EnrollmentToken> {
  return apiFetch<EnrollmentToken>(`/v1/organizations/${seg(orgId)}/device-enrollment-tokens`, {
    method: "POST",
  });
}

export function revokeDevice(orgId: string, deviceId: string): Promise<Device> {
  return apiFetch<Device>(`/v1/organizations/${seg(orgId)}/devices/${seg(deviceId)}/revoke`, {
    method: "POST",
  });
}

export function listExposureDevices(
  orgId: string,
  signal?: AbortSignal,
  cursor?: string | null,
): Promise<Page<ExposureDeviceSummary>> {
  return fetchPage<ExposureDeviceSummary>(`/v1/organizations/${seg(orgId)}/exposure/devices`, signal, cursor);
}

export function getDeviceExposure(
  orgId: string,
  deviceId: string,
  status: FindingStatusFilter = "open",
  signal?: AbortSignal,
): Promise<DeviceExposure> {
  const query = new URLSearchParams({ status }).toString();
  return apiFetch<DeviceExposure>(
    `/v1/organizations/${seg(orgId)}/devices/${seg(deviceId)}/exposure?${query}`,
    { signal },
  );
}

/** Why each open finding matters and how to fix it, plus the few to fix first. Loaded after the
 * exposure so the page never waits on it. */
export function getDeviceExplanations(
  orgId: string,
  deviceId: string,
  signal?: AbortSignal,
): Promise<DeviceExplanations> {
  return apiFetch<DeviceExplanations>(
    `/v1/organizations/${seg(orgId)}/devices/${seg(deviceId)}/explanations`,
    { signal },
  );
}

/** What the local MCP proxy saw on a device: wrapped servers, 7-day counts and recent events
 * (rule IDs and counts only, never values). 404 from a backend without the MCP proxy. */
export function getDeviceMcpActivity(orgId: string, deviceId: string, signal?: AbortSignal): Promise<McpActivity> {
  return apiFetch<McpActivity>(`/v1/organizations/${seg(orgId)}/devices/${seg(deviceId)}/mcp-activity`, { signal });
}

// ---------------------------------------------------------------- cloud accounts (AWS)

const cloudAccounts = (orgId: string) => `/v1/organizations/${seg(orgId)}/cloud-accounts`;

/** Step 1 of connecting AWS: returns the account with its external ID and role setup. */
export function createCloudAccount(
  orgId: string,
  body: Omit<CloudAccountCreate, "provider">,
): Promise<CloudAccountOut> {
  return apiFetch<CloudAccountOut>(cloudAccounts(orgId), {
    method: "POST",
    body: { provider: "aws", ...body },
  });
}

export function listCloudAccounts(
  orgId: string,
  signal?: AbortSignal,
  cursor?: string | null,
): Promise<Page<CloudAccountOut>> {
  return fetchPage<CloudAccountOut>(cloudAccounts(orgId), signal, cursor);
}

export function getCloudAccount(orgId: string, accountId: string, signal?: AbortSignal): Promise<CloudAccountOut> {
  return apiFetch<CloudAccountOut>(`${cloudAccounts(orgId)}/${seg(accountId)}`, { signal });
}

export function updateCloudAccount(
  orgId: string,
  accountId: string,
  patch: CloudAccountUpdate,
): Promise<CloudAccountOut> {
  return apiFetch<CloudAccountOut>(`${cloudAccounts(orgId)}/${seg(accountId)}`, { method: "PATCH", body: patch });
}

/** Assumes the role now and reports status and permission coverage. */
export function verifyCloudAccount(orgId: string, accountId: string): Promise<CloudAccountOut> {
  return apiFetch<CloudAccountOut>(`${cloudAccounts(orgId)}/${seg(accountId)}/verify`, { method: "POST" });
}

/** Disables the account (status "disabled"); its data is kept. */
export function disableCloudAccount(orgId: string, accountId: string): Promise<CloudAccountOut | undefined> {
  return apiFetch<CloudAccountOut | undefined>(`${cloudAccounts(orgId)}/${seg(accountId)}`, { method: "DELETE" });
}

/** Queues a scan. 409 when one is already queued or running. */
export function startCloudScan(orgId: string, accountId: string): Promise<ScanJobOut> {
  return apiFetch<ScanJobOut>(`${cloudAccounts(orgId)}/${seg(accountId)}/scans`, { method: "POST" });
}

export function listCloudScans(orgId: string, accountId: string, signal?: AbortSignal): Promise<ScanJobOut[]> {
  return apiFetch<ScanJobOut[]>(`${cloudAccounts(orgId)}/${seg(accountId)}/scans`, { signal });
}

export function getScanJob(orgId: string, scanId: string, signal?: AbortSignal): Promise<ScanJobOut> {
  return apiFetch<ScanJobOut>(`/v1/organizations/${seg(orgId)}/scans/${seg(scanId)}`, { signal });
}

export function getCloudInventory(orgId: string, accountId: string, signal?: AbortSignal): Promise<CloudInventory> {
  return apiFetch<CloudInventory>(`${cloudAccounts(orgId)}/${seg(accountId)}/inventory`, { signal });
}

/**
 * Effective access rows for one bucket (wave 2). The contract names the rows only, so a bare list
 * and an object holding them under `rows` (or `reach`) are both accepted.
 */
export async function getBucketAccess(
  orgId: string,
  accountId: string,
  bucketArn: string,
  signal?: AbortSignal,
): Promise<ReachRow[]> {
  const query = new URLSearchParams({ bucket_arn: bucketArn }).toString();
  const body = await apiFetch<unknown>(`${cloudAccounts(orgId)}/${seg(accountId)}/access?${query}`, { signal });
  if (Array.isArray(body)) return body as ReachRow[];
  if (body && typeof body === "object") {
    const o = body as { rows?: unknown; reach?: unknown };
    if (Array.isArray(o.rows)) return o.rows as ReachRow[];
    if (Array.isArray(o.reach)) return o.reach as ReachRow[];
  }
  return [];
}

// ---------------------------------------------------------------- members

export function getCurrentUser(signal?: AbortSignal): Promise<CurrentUser> {
  return apiFetch<CurrentUser>("/v1/auth/me", { signal });
}

const MAX_MEMBER_PAGES = 20; // 2,000 members

/**
 * Every member of the organization, page by page. complete is false when the list is cut: at
 * MAX_MEMBER_PAGES, or because a later page failed. Throws when the first page fails.
 */
export async function listAllMembers(
  orgId: string,
  signal?: AbortSignal,
): Promise<{ members: Member[]; complete: boolean }> {
  const path = `/v1/organizations/${seg(orgId)}/members`;
  const members = new Map<string, Member>();
  let cursor: string | null = null;
  for (let n = 0; n < MAX_MEMBER_PAGES; n++) {
    try {
      const page: Page<Member> = await fetchPage<Member>(path, signal, cursor);
      for (const m of page.items) members.set(m.user_id, m);
      cursor = page.nextCursor;
    } catch (err) {
      if (n === 0 || signal?.aborted) throw err;
      break;
    }
    if (!cursor) return { members: [...members.values()], complete: true };
  }
  return { members: [...members.values()], complete: false };
}

// ---------------------------------------------------------------- fix-it workflows (wave 3)

const org = (orgId: string) => `/v1/organizations/${seg(orgId)}`;

/** Steps, commands and tracking for one finding. 404 from a backend without fixes. */
export function getFindingFix(orgId: string, findingId: string, signal?: AbortSignal): Promise<FindingFix> {
  return apiFetch<FindingFix>(`${org(orgId)}/findings/${seg(findingId)}/fix`, { signal });
}

/** Creates the finding's remediation on the first call; changes only the fields sent. */
export function updateRemediation(orgId: string, findingId: string, body: RemediationUpdate): Promise<RemediationOut> {
  return apiFetch<RemediationOut>(`${org(orgId)}/findings/${seg(findingId)}/remediation`, { method: "PUT", body });
}

/**
 * The Fix queue. The contract gives "a list with the finding summary; counts by state", so an
 * object holding the list under `items` (or `remediations`) and a bare list are both accepted;
 * counts are worked out from the list when the backend doesn't send them.
 */
export async function listRemediations(
  orgId: string,
  filters: RemediationListFilters = {},
  signal?: AbortSignal,
): Promise<RemediationList> {
  const params = new URLSearchParams();
  if (filters.state) params.set("state", filters.state);
  if (filters.assignee) params.set("assignee", filters.assignee);
  if (filters.source) params.set("source", filters.source);
  const query = params.toString();
  const body = await apiFetch<unknown>(`${org(orgId)}/remediations${query ? `?${query}` : ""}`, { signal });
  let items: RemediationListItem[] = [];
  let counts: RemediationCounts | null = null;
  if (Array.isArray(body)) {
    items = body as RemediationListItem[];
  } else if (body && typeof body === "object") {
    const o = body as { items?: unknown; remediations?: unknown; counts?: unknown };
    const list = Array.isArray(o.items) ? o.items : Array.isArray(o.remediations) ? o.remediations : [];
    items = list as RemediationListItem[];
    if (o.counts && typeof o.counts === "object") counts = o.counts as RemediationCounts;
  }
  if (!counts) {
    counts = {};
    for (const item of items) {
      const state = item.state as keyof RemediationCounts;
      counts[state] = (counts[state] ?? 0) + 1;
    }
  }
  return { items, counts };
}

/** The remediation's timeline, oldest first. A bare list or `{events: [...]}`. */
export async function getRemediationEvents(
  orgId: string,
  remediationId: string,
  signal?: AbortSignal,
): Promise<RemediationEvent[]> {
  const body = await apiFetch<unknown>(`${org(orgId)}/remediations/${seg(remediationId)}/events`, { signal });
  const list = Array.isArray(body)
    ? body
    : body && typeof body === "object" && Array.isArray((body as { events?: unknown }).events)
      ? (body as { events: unknown[] }).events
      : [];
  return list.filter((e): e is Record<string, unknown> => e != null && typeof e === "object").map(normalizeEvent);
}

const str = (v: unknown): string | null => (typeof v === "string" && v ? v : null);

/**
 * The contract names the event fields only in words ("who, when, from_state, to_state, note"),
 * so the time may come as `at`, `created_at` or `occurred_at`, and who as `actor`, `user` or
 * `who` (a user object or an email).
 */
function normalizeEvent(raw: Record<string, unknown>, index: number): RemediationEvent {
  const who = raw.actor ?? raw.user ?? raw.who ?? null;
  let actor: RemediationEvent["actor"] = null;
  if (typeof who === "string" && who) actor = { id: who, email: who };
  else if (who && typeof who === "object") {
    const w = who as Record<string, unknown>;
    const email = str(w.email);
    if (email) actor = { id: str(w.id) ?? str(w.user_id) ?? email, email };
  } else {
    const email = str(raw.actor_email) ?? str(raw.user_email);
    if (email) actor = { id: str(raw.actor_user_id) ?? str(raw.user_id) ?? email, email };
  }
  return {
    id: str(raw.id) ?? String(index),
    at: str(raw.at) ?? str(raw.created_at) ?? str(raw.occurred_at) ?? "",
    actor,
    from_state: str(raw.from_state),
    to_state: str(raw.to_state) ?? "",
    note: str(raw.note),
  };
}

// ---------------------------------------------------------------- organization-wide reads

export function getOverview(orgId: string, signal?: AbortSignal): Promise<Overview> {
  return apiFetch<Overview>(`/v1/organizations/${seg(orgId)}/overview`, { signal });
}

export interface FindingFilter {
  kind: "risk" | "secret" | "cloud";
  status: "open" | "resolved" | "dismissed";
  deviceId?: string;
}

export function listFindings(
  orgId: string,
  filter: FindingFilter,
  signal?: AbortSignal,
  cursor?: string | null,
): Promise<Page<OrgFinding>> {
  const query = new URLSearchParams({ kind: filter.kind, status: filter.status });
  if (filter.deviceId) query.set("device_id", filter.deviceId);
  return fetchPage<OrgFinding>(`/v1/organizations/${seg(orgId)}/findings?${query}`, signal, cursor);
}

export function getToolReach(
  orgId: string,
  toolId: string,
  options: { onlyRisks: boolean; limit: number; offset: number },
  signal?: AbortSignal,
): Promise<ToolReach> {
  const query = new URLSearchParams({
    only_risks: String(options.onlyRisks),
    limit: String(options.limit),
    offset: String(options.offset),
  });
  return apiFetch<ToolReach>(`/v1/organizations/${seg(orgId)}/ai-tools/${seg(toolId)}/reach?${query}`, { signal });
}

export function listMcpActivity(orgId: string, signal?: AbortSignal): Promise<McpDeviceActivity[]> {
  return apiFetch<McpDeviceActivity[]>(`/v1/organizations/${seg(orgId)}/mcp-activity`, { signal });
}
