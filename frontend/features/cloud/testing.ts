// Route-table fetch mock for the cloud tests: method + path, with an optional queue of answers.

import { vi } from "vitest";

export { apiError, json } from "@/features/exposure/testing";

type Route = { method: string; path: string; respond: (init?: RequestInit) => Response };
const routes: Route[] = [];

export const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
  const method = init?.method ?? "GET";
  const path = String(input);
  // The newest matching route wins, so a test can override a default.
  const route = [...routes].reverse().find((r) => r.method === method && r.path === path);
  if (!route) throw new Error(`unexpected request ${method} ${path}`);
  return route.respond(init);
});

export function on(method: string, path: string, respond: (init?: RequestInit) => Response) {
  routes.push({ method, path, respond });
}

/** Answers in turn; the last one repeats. */
export function onSequence(method: string, path: string, responses: (() => Response)[]) {
  let i = 0;
  on(method, path, () => responses[Math.min(i++, responses.length - 1)]());
}

export function resetRoutes() {
  routes.length = 0;
  fetchMock.mockClear();
}

export function calls(method: string, path: string): RequestInit[] {
  return fetchMock.mock.calls
    .filter(([input, init]) => String(input) === path && (init?.method ?? "GET") === method)
    .map(([, init]) => init ?? {});
}

export function bodyOf(init: RequestInit): unknown {
  return JSON.parse(String(init.body));
}
