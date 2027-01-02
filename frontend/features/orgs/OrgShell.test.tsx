import { fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { clearToken, setToken } from "@/lib/auth";

import { OrgShell } from "./OrgShell";

const nav = vi.hoisted(() => ({ pathname: "/", push: vi.fn() }));
vi.mock("next/navigation", () => ({
  usePathname: () => nav.pathname,
  useRouter: () => ({ push: nav.push, replace: vi.fn() }),
}));

const ORG = "org-1";
const orgs = [
  { id: ORG, name: "Acme", slug: "acme", is_synthetic: false, role: "viewer" },
  { id: "org-2", name: "Lab", slug: "lab", is_synthetic: true, role: "admin" },
];

beforeEach(() => {
  nav.push.mockClear();
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => new Response(JSON.stringify(orgs), { status: 200, headers: { "Content-Type": "application/json" } })),
  );
  setToken("jwt-test", 900);
});

afterEach(() => {
  vi.unstubAllGlobals();
  clearToken();
});

async function renderAt(pathname: string) {
  nav.pathname = pathname;
  render(
    <OrgShell orgId={ORG}>
      <p>page</p>
    </OrgShell>,
  );
  return screen.findByRole("navigation", { name: "Organization sections" });
}

describe("OrgShell navigation", () => {
  it("links to Devices and to AI access, marking the current one", async () => {
    const navEl = await renderAt(`/orgs/${ORG}/devices`);
    const devices = within(navEl).getByRole("link", { name: "Devices" });
    const exposure = within(navEl).getByRole("link", { name: "AI access" });
    expect(devices).toHaveAttribute("href", `/orgs/${ORG}/devices`);
    expect(devices).toHaveAttribute("aria-current", "page");
    expect(exposure).toHaveAttribute("href", `/orgs/${ORG}/exposure`);
    expect(exposure).not.toHaveAttribute("aria-current");
  });

  it("counts a device's exposure view as part of the exposure section", async () => {
    const navEl = await renderAt(`/orgs/${ORG}/devices/dev-1/exposure`);
    expect(within(navEl).getByRole("link", { name: "AI access" })).toHaveAttribute("aria-current", "page");
    expect(within(navEl).getByRole("link", { name: "Devices" })).not.toHaveAttribute("aria-current");
  });

  it("keeps the exposure section when switching organization", async () => {
    await renderAt(`/orgs/${ORG}/exposure`);
    fireEvent.click(screen.getByRole("button", { name: /Acme/ }));
    fireEvent.change(screen.getByRole("combobox", { name: "Organization" }), { target: { value: "org-2" } });
    expect(nav.push).toHaveBeenCalledWith("/orgs/org-2/exposure");
  });

  it("links to Cloud and marks it current on the cloud pages", async () => {
    const navEl = await renderAt(`/orgs/${ORG}/cloud/acc-1`);
    const cloud = within(navEl).getByRole("link", { name: "Cloud" });
    expect(cloud).toHaveAttribute("href", `/orgs/${ORG}/cloud`);
    expect(cloud).toHaveAttribute("aria-current", "page");
    expect(within(navEl).getByRole("link", { name: "Devices" })).not.toHaveAttribute("aria-current");
    expect(within(navEl).getByRole("link", { name: "AI access" })).not.toHaveAttribute("aria-current");
  });

  it("keeps the cloud section when switching organization", async () => {
    await renderAt(`/orgs/${ORG}/cloud/acc-1`);
    fireEvent.click(screen.getByRole("button", { name: /Acme/ }));
    fireEvent.change(screen.getByRole("combobox", { name: "Organization" }), { target: { value: "org-2" } });
    expect(nav.push).toHaveBeenCalledWith("/orgs/org-2/cloud");
  });

  it("links to the Fix queue and keeps it when switching organization", async () => {
    const navEl = await renderAt(`/orgs/${ORG}/fixes`);
    const fixes = within(navEl).getByRole("link", { name: "Fix queue" });
    expect(fixes).toHaveAttribute("href", `/orgs/${ORG}/fixes`);
    expect(fixes).toHaveAttribute("aria-current", "page");
    expect(within(navEl).getByRole("link", { name: "Devices" })).not.toHaveAttribute("aria-current");
    fireEvent.click(screen.getByRole("button", { name: /Acme/ }));
    fireEvent.change(screen.getByRole("combobox", { name: "Organization" }), { target: { value: "org-2" } });
    expect(nav.push).toHaveBeenCalledWith("/orgs/org-2/fixes");
  });

  it("goes to devices when switching organization from the devices page", async () => {
    await renderAt(`/orgs/${ORG}/devices`);
    fireEvent.click(screen.getByRole("button", { name: /Acme/ }));
    fireEvent.change(screen.getByRole("combobox", { name: "Organization" }), { target: { value: "org-2" } });
    expect(nav.push).toHaveBeenCalledWith("/orgs/org-2/devices");
  });
});
