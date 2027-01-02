import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  ApiError,
  apiFetch,
  createEnrollmentToken,
  getBucketAccess,
  getDeviceExposure,
  getDeviceMcpActivity,
  listAllMembers,
  listDevices,
  listExposureDevices,
  login,
  logout,
  parseError,
  revokeDevice,
  setUnauthorizedHandler,
  updateCloudAccount,
} from "./api";
import { clearToken, getToken, safeNextPath, setToken } from "./auth";

function jsonResponse(status: number, body: unknown, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", ...headers },
  });
}

const fetchMock = vi.fn<typeof fetch>();

beforeEach(() => {
  clearToken();
  fetchMock.mockReset();
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  vi.unstubAllGlobals();
  setUnauthorizedHandler(null);
});

describe("token storage", () => {
  it("keeps the token in memory and sessionStorage, never localStorage", () => {
    setToken("tok-1", 900);
    expect(getToken()).toBe("tok-1");
    expect(window.sessionStorage.getItem("datashield.session")).toContain("tok-1");
    expect(window.localStorage.length).toBe(0);
    expect(document.cookie).toBe("");
  });

  it("restores the token from sessionStorage after a reload", async () => {
    setToken("tok-2", 900);
    vi.resetModules();
    const fresh = await import("./auth"); // new module instance: empty memory
    expect(fresh.getToken()).toBe("tok-2");
  });

  it("treats an expired token as signed out and removes it", () => {
    const now = Date.now();
    setToken("old", 60, now - 120_000);
    expect(getToken(now)).toBeNull();
    expect(window.sessionStorage.getItem("datashield.session")).toBeNull();
  });

  it("ignores a corrupt sessionStorage entry", () => {
    window.sessionStorage.setItem("datashield.session", "{not json");
    expect(getToken()).toBeNull();
    expect(window.sessionStorage.getItem("datashield.session")).toBeNull();
  });

  it("only follows same-site paths after login", () => {
    expect(safeNextPath("/orgs/abc/devices")).toBe("/orgs/abc/devices");
    expect(safeNextPath("//evil.example")).toBe("/orgs");
    expect(safeNextPath("https://evil.example")).toBe("/orgs");
    expect(safeNextPath("/\\evil.example")).toBe("/orgs");
    expect(safeNextPath(null)).toBe("/orgs");
  });
});

describe("login and logout", () => {
  it("posts credentials without a bearer token and stores the access token", async () => {
    fetchMock.mockResolvedValueOnce(
      jsonResponse(200, { access_token: "jwt-abc", token_type: "bearer", expires_in: 900 }),
    );
    await login("a@example.com", "pw");
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/v1/auth/login");
    expect(init?.method).toBe("POST");
    expect(JSON.parse(init?.body as string)).toEqual({ email: "a@example.com", password: "pw" });
    expect((init?.headers as Record<string, string>).Authorization).toBeUndefined();
    expect(getToken()).toBe("jwt-abc");

    logout();
    expect(getToken()).toBeNull();
    expect(window.sessionStorage.length).toBe(0);
  });

  it("does not call the sign-out handler for a failed login", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    fetchMock.mockResolvedValueOnce(
      jsonResponse(401, { error: { code: "unauthorized", message: "Invalid email or password", request_id: "r1" } }),
    );
    await expect(login("a@example.com", "bad")).rejects.toMatchObject({ status: 401 });
    expect(handler).not.toHaveBeenCalled();
  });
});

describe("authenticated requests", () => {
  it("sends the bearer token and calls the right URL", async () => {
    setToken("jwt-1", 900);
    fetchMock.mockResolvedValueOnce(jsonResponse(200, []));
    await listDevices("org-1");
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/v1/organizations/org-1/devices");
    expect((init?.headers as Record<string, string>).Authorization).toBe("Bearer jwt-1");
  });

  it("pages through lists with the X-Next-Cursor header", async () => {
    setToken("jwt-1", 900);
    fetchMock.mockResolvedValueOnce(new Response('[{"id":"d1"}]', { headers: { "X-Next-Cursor": "a.b" } }));
    expect(await listDevices("org-1")).toEqual({ items: [{ id: "d1" }], nextCursor: "a.b" });
    fetchMock.mockResolvedValueOnce(jsonResponse(200, []));
    expect(await listDevices("org-1", undefined, "a+b.c")).toEqual({ items: [], nextCursor: null });
    expect(fetchMock.mock.calls[1][0]).toBe("/api/v1/organizations/org-1/devices?cursor=a%2Bb.c");
  });

  it("stops at a cap when the member list never ends", async () => {
    setToken("jwt-1", 900);
    let n = 0;
    fetchMock.mockImplementation(
      async () => new Response(JSON.stringify([{ user_id: `u${n++}` }]), { headers: { "X-Next-Cursor": "again" } }),
    );
    const { members, complete } = await listAllMembers("org-1");
    expect([members.length, complete, fetchMock.mock.calls.length]).toEqual([20, false, 20]);
  });

  it("uses the device admin endpoints", async () => {
    setToken("jwt-1", 900);
    fetchMock.mockResolvedValueOnce(jsonResponse(201, { id: "t1", token: "dsenr_x", expires_at: "2026-12-29T15:00:00Z" }));
    await createEnrollmentToken("org-1");
    expect(fetchMock.mock.calls[0][0]).toBe("/api/v1/organizations/org-1/device-enrollment-tokens");
    expect(fetchMock.mock.calls[0][1]?.method).toBe("POST");

    fetchMock.mockResolvedValueOnce(jsonResponse(200, { id: "d1", status: "revoked" }));
    await revokeDevice("org-1", "d1");
    expect(fetchMock.mock.calls[1][0]).toBe("/api/v1/organizations/org-1/devices/d1/revoke");
    expect(fetchMock.mock.calls[1][1]?.method).toBe("POST");
  });

  it("uses the exposure read endpoints, asking for open findings by default", async () => {
    setToken("jwt-1", 900);
    fetchMock.mockImplementation(async () => jsonResponse(200, []));
    await listExposureDevices("org-1");
    await getDeviceExposure("org-1", "dev-1");
    await getDeviceExposure("org-1", "dev-1", "resolved");
    await getDeviceExposure("org-1", "dev-1", "all");
    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
      "/api/v1/organizations/org-1/exposure/devices",
      "/api/v1/organizations/org-1/devices/dev-1/exposure?status=open",
      "/api/v1/organizations/org-1/devices/dev-1/exposure?status=resolved",
      "/api/v1/organizations/org-1/devices/dev-1/exposure?status=all",
    ]);
    expect(fetchMock.mock.calls.every(([, init]) => (init?.method ?? "GET") === "GET")).toBe(true);
  });

  it("uses the wave 2 endpoints: MCP activity, bucket access and the scan schedule", async () => {
    setToken("jwt-1", 900);
    const row = { principal_arn: "*", principal_kind: "anyone", bucket_arn: "arn:aws:s3:::a b" };
    fetchMock
      .mockResolvedValueOnce(jsonResponse(200, { wrapped_servers: [], servers: [], recent: [] }))
      .mockResolvedValueOnce(jsonResponse(200, [row]))
      .mockResolvedValueOnce(jsonResponse(200, { rows: [row] }))
      .mockResolvedValueOnce(jsonResponse(200, { unexpected: true }))
      .mockResolvedValueOnce(jsonResponse(200, { id: "acc-1", scan_schedule: "weekly" }));

    await getDeviceMcpActivity("org-1", "dev-1");
    expect(await getBucketAccess("org-1", "acc-1", "arn:aws:s3:::a b")).toEqual([row]);
    expect(await getBucketAccess("org-1", "acc-1", "arn:aws:s3:::a b")).toEqual([row]);
    expect(await getBucketAccess("org-1", "acc-1", "arn:aws:s3:::a b")).toEqual([]);
    await updateCloudAccount("org-1", "acc-1", { scan_schedule: "weekly" });

    const urls = fetchMock.mock.calls.map(([url]) => url);
    expect(urls[0]).toBe("/api/v1/organizations/org-1/devices/dev-1/mcp-activity");
    expect(urls[1]).toBe(
      "/api/v1/organizations/org-1/cloud-accounts/acc-1/access?bucket_arn=arn%3Aaws%3As3%3A%3A%3Aa+b",
    );
    const patch = fetchMock.mock.calls[4][1];
    expect(patch?.method).toBe("PATCH");
    expect(JSON.parse(String(patch?.body))).toEqual({ scan_schedule: "weekly" });
  });

  it("encodes path segments", async () => {
    setToken("jwt-1", 900);
    fetchMock.mockResolvedValueOnce(jsonResponse(200, []));
    await listDevices("../x?y");
    expect(fetchMock.mock.calls[0][0]).toBe("/api/v1/organizations/..%2Fx%3Fy/devices");
  });

  it("on 401 clears the token and calls the sign-out handler", async () => {
    setToken("jwt-1", 900);
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    fetchMock.mockResolvedValueOnce(
      jsonResponse(401, { error: { code: "unauthorized", message: "Not authenticated", request_id: "r2" } }),
    );
    await expect(listDevices("org-1")).rejects.toBeInstanceOf(ApiError);
    expect(handler).toHaveBeenCalledTimes(1);
    expect(getToken()).toBeNull();
    expect(window.sessionStorage.length).toBe(0);
  });

  it("without a token, does not call the API and signs out", async () => {
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    await expect(listDevices("org-1")).rejects.toMatchObject({ status: 401 });
    expect(fetchMock).not.toHaveBeenCalled();
    expect(handler).toHaveBeenCalledTimes(1);
  });

  it("does not sign out on 403", async () => {
    setToken("jwt-1", 900);
    const handler = vi.fn();
    setUnauthorizedHandler(handler);
    fetchMock.mockResolvedValueOnce(
      jsonResponse(403, { error: { code: "forbidden", message: "Insufficient role for this action", request_id: "r3" } }),
    );
    await expect(createEnrollmentToken("org-1")).rejects.toMatchObject({ status: 403, code: "forbidden" });
    expect(handler).not.toHaveBeenCalled();
    expect(getToken()).toBe("jwt-1");
  });

  it("turns a network failure into a friendly ApiError", async () => {
    setToken("jwt-1", 900);
    fetchMock.mockRejectedValueOnce(new TypeError("Failed to fetch"));
    await expect(apiFetch("/v1/organizations")).rejects.toMatchObject({ status: 0, code: "network_error" });
  });
});

describe("parseError", () => {
  it("reads the backend error envelope", async () => {
    const err = await parseError(
      jsonResponse(422, {
        error: {
          code: "validation_error",
          message: "Request validation failed",
          request_id: "req-9",
          details: [{ field: "body.email", message: "not an email", type: "value_error" }],
        },
      }),
    );
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(422);
    expect(err.code).toBe("validation_error");
    expect(err.message).toBe("Request validation failed");
    expect(err.requestId).toBe("req-9");
    expect(err.details).toEqual([{ field: "body.email", message: "not an email", type: "value_error" }]);
  });

  it("falls back for non-JSON bodies", async () => {
    const err = await parseError(new Response("<html>Bad gateway</html>", { status: 502, headers: { "X-Request-ID": "gw-1" } }));
    expect(err.status).toBe(502);
    expect(err.code).toBe("error");
    expect(err.message).toMatch(/server had a problem/);
    expect(err.requestId).toBe("gw-1");
  });

  it("falls back to a status message when the envelope has no message", async () => {
    const err = await parseError(jsonResponse(403, { error: { code: "forbidden" } }));
    expect(err.message).toMatch(/permission/);
  });
});
