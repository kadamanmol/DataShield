// Route-table fetch mock shared by the exposure tests.

import { vi } from "vitest";

export function json(status: number, body: unknown) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
}

export function apiError(status: number, code: string, message: string) {
  return json(status, { error: { code, message, request_id: "r" } });
}

type Route = { path: string; respond: () => Response };
const routes: Route[] = [];

export const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
  const method = init?.method ?? "GET";
  const path = String(input);
  const route = method === "GET" ? routes.find((r) => r.path === path) : undefined;
  if (!route) throw new Error(`unexpected request ${method} ${path}`);
  return route.respond();
});

export function onGet(path: string, respond: () => Response) {
  routes.push({ path, respond });
}

export function resetRoutes() {
  routes.length = 0;
  fetchMock.mockClear();
}

export function requestedPaths(): string[] {
  return fetchMock.mock.calls.map(([input]) => String(input));
}
