// "Load more" on the three paged lists: the same hook and button, each with its own view.

import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { clearToken, setToken } from "@/lib/auth";

import { CloudAccountsView } from "./cloud/CloudAccountsView";
import { accountsPath, scannedAccount } from "./cloud/fixtures";
import { DevicesView } from "./devices/DevicesView";
import { ExposureOverview } from "./exposure/ExposureOverview";
import { ORG, overviewPath, scannedMac, unscannedMac } from "./exposure/fixtures";

const ORG2 = "99999999-9999-9999-9999-999999999999";
const devicesPath = (org = ORG) => `/api/v1/organizations/${org}/devices`;

type Answer = Response | Promise<Response>;
let routes: Record<string, () => Answer> = {};
const fetchMock = vi.fn<typeof fetch>(async (input, init) => {
  const key = `${init?.method ?? "GET"} ${String(input)}`;
  if (!routes[key]) throw new Error(`unexpected request ${key}`);
  return routes[key]();
});
const on = (path: string, respond: () => Answer, method = "GET") => (routes[`${method} ${path}`] = respond);
const requests = (path: string) => fetchMock.mock.calls.filter(([input]) => String(input) === path).length;

const page = (rows: unknown, next: string | null = null) =>
  new Response(JSON.stringify(rows), { status: 200, headers: next ? { "X-Next-Cursor": next } : {} });
const failure = (status: number, message: string) =>
  new Response(JSON.stringify({ error: { code: "error", message, request_id: "r" } }), { status });

/** An answer that comes when the test says so. */
function later() {
  let answer: (r: Response) => void = () => undefined;
  const promise = new Promise<Response>((resolve) => (answer = resolve));
  return { promise, answer: (r: Response) => act(async () => answer(r)) };
}

const device = (n: number, extra = {}) => ({
  id: `d-${n}`,
  name: `Mac ${n}`,
  platform: "macos",
  os_version: null,
  agent_version: null,
  status: "active",
  enrolled_at: "2026-12-01T00:00:00Z",
  last_seen_at: null,
  revoked_at: null,
  ...extra,
});

const names = () => screen.queryAllByRole("rowheader").map((h) => h.textContent);
const moreButton = () => screen.findByRole("button", { name: /^Load more/ });

beforeEach(() => {
  routes = {};
  fetchMock.mockClear();
  vi.stubGlobal("fetch", fetchMock);
  setToken("jwt-test", 900);
});

afterEach(() => {
  vi.unstubAllGlobals();
  clearToken();
});

describe("Load more", () => {
  it("adds the next page, once per id, and says when everything is shown", async () => {
    const second = later();
    on(devicesPath(), () => page([device(1), device(2)], "c1"));
    on(`${devicesPath()}?cursor=c1`, () => second.promise);
    render(<DevicesView orgId={ORG} role="viewer" />);

    const button = await moreButton();
    expect(screen.getByRole("status")).toHaveTextContent("Showing 2 devices. There are more.");
    button.focus();
    fireEvent.click(button);
    fireEvent.click(button); // a second press while loading asks nothing
    expect(button).toHaveTextContent("Loading more…");
    expect(button).toHaveAttribute("aria-disabled", "true");
    expect(button).toHaveFocus();
    expect(names()).toEqual(["Mac 1", "Mac 2"]);

    await second.answer(page([device(2, { name: "Mac 2 renamed" }), device(3)]));
    expect(names()).toEqual(["Mac 1", "Mac 2 renamed", "Mac 3"]);
    expect(requests(`${devicesPath()}?cursor=c1`)).toBe(1);
    expect(screen.queryByRole("button", { name: /Load/ })).not.toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveTextContent("Showing all 3 devices.");
    expect(screen.getByRole("status")).toHaveFocus();
  });

  it("shows nothing extra when the first page is everything", async () => {
    on(devicesPath(), () => page([device(1)]));
    render(<DevicesView orgId={ORG} role="viewer" />);
    await screen.findByRole("table");
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
    expect(screen.queryByText(/Showing/)).not.toBeInTheDocument();
  });

  it("keeps the rows when the next page fails, and tries again", async () => {
    on(devicesPath(), () => page([device(1)], "c1"));
    on(`${devicesPath()}?cursor=c1`, () => failure(500, "Server broke"));
    render(<DevicesView orgId={ORG} role="viewer" />);
    fireEvent.click(await moreButton());

    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load more devices: Server broke");
    expect(names()).toEqual(["Mac 1"]);
    on(`${devicesPath()}?cursor=c1`, () => page([device(2)]));
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    await waitFor(() => expect(names()).toEqual(["Mac 1", "Mac 2"]));
    expect(screen.queryByRole("alert")).not.toBeInTheDocument();
  });

  it("gets a fresh cursor when the server no longer takes the old one", async () => {
    let first = "old";
    on(devicesPath(), () => page([device(1)], first));
    on(`${devicesPath()}?cursor=old`, () => failure(422, "This page cursor is not valid"));
    on(`${devicesPath()}?cursor=new`, () => page([device(2)]));
    render(<DevicesView orgId={ORG} role="viewer" />);
    const button = await moreButton();
    first = "new";
    fireEvent.click(button);
    await waitFor(() => expect(requests(devicesPath())).toBe(2));
    fireEvent.click(await moreButton());
    await waitFor(() => expect(names()).toEqual(["Mac 1", "Mac 2"]));
  });

  it("drops an answer that comes after the organization changed or the page closed", async () => {
    const late = later();
    const lateToo = later();
    on(devicesPath(), () => page([device(1)], "c1"));
    on(`${devicesPath()}?cursor=c1`, () => late.promise);
    on(devicesPath(ORG2), () => page([device(7)], "c2"));
    on(`${devicesPath(ORG2)}?cursor=c2`, () => lateToo.promise);
    const errors = vi.spyOn(console, "error");

    const view = render(<DevicesView orgId={ORG} role="viewer" />);
    fireEvent.click(await moreButton());
    view.rerender(<DevicesView orgId={ORG2} role="viewer" />);
    expect(names()).toEqual([]); // never the other organization's rows
    await waitFor(() => expect(names()).toEqual(["Mac 7"]));
    await late.answer(page([device(2)]));
    expect(names()).toEqual(["Mac 7"]);

    fireEvent.click(await moreButton()); // not stuck on the dropped request
    view.unmount();
    await lateToo.answer(page([device(8)]));
    expect(errors).not.toHaveBeenCalled();
    errors.mockRestore();
  });
});

describe("refresh after more pages were loaded", () => {
  const second = { ...scannedAccount, id: "a-2", name: "Second" };

  async function openTwoPages() {
    on(accountsPath, () => page([scannedAccount], "c1"));
    on(`${accountsPath}?cursor=c1`, () => page([second], "c2"));
    render(<CloudAccountsView orgId={ORG} role="admin" />);
    fireEvent.click(await moreButton());
    await waitFor(() => expect(names()).toEqual(["Production", "Second"]));
    fireEvent.click(screen.getByRole("button", { name: "Connect AWS account" }));
  }

  it("reads as far as before and keeps the next page reachable", async () => {
    await openTwoPages();
    on(`${accountsPath}?cursor=c1`, () => page([{ ...second, name: "Second renamed" }], "c2"));
    fireEvent.click(screen.getByRole("button", { name: "Close" })); // closing the panel reloads
    expect(names()).toEqual(["Production", "Second"]); // shown until the new ones are in
    await waitFor(() => expect(names()).toEqual(["Production", "Second renamed"]));
    expect(await moreButton()).toBeInTheDocument();
    expect(requests(`${accountsPath}?cursor=c2`)).toBe(0);
  });

  it("keeps every row when the refresh fails half way", async () => {
    await openTwoPages();
    on(`${accountsPath}?cursor=c1`, () => failure(500, "Server broke"));
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load cloud accounts: Server broke");
    expect(names()).toEqual(["Production", "Second"]);
  });
});

describe("ExposureOverview with more pages", () => {
  it("doesn't claim that no device has scanned while there are pages left", async () => {
    on(overviewPath, () => page([unscannedMac], "c1"));
    on(`${overviewPath}?cursor=c1`, () => page([scannedMac]));
    render(<ExposureOverview orgId={ORG} />);

    const button = await moreButton();
    expect(screen.queryByText(/No device has uploaded a scan yet/)).not.toBeInTheDocument();
    expect(within(screen.getByRole("table")).getByText("No scan yet")).toBeInTheDocument();
    fireEvent.click(button);
    expect(await screen.findByRole("link", { name: "Dev MacBook" })).toBeInTheDocument();
    expect(screen.getAllByRole("rowheader")).toHaveLength(2);
  });
});
