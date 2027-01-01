import { act, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { setUnauthorizedHandler } from "@/lib/api";
import { clearToken, setToken } from "@/lib/auth";
import type { Role } from "@/lib/types";

import { CloudAccountsView } from "./CloudAccountsView";
import {
  ACCOUNT,
  AWS_ID,
  ORG,
  ROLE_ARN,
  accountPath,
  accountsPath,
  cloudformationYaml,
  failedAccount,
  finishedScan,
  pendingAccount,
  queuedScan,
  runningScan,
  scanPath,
  scannedAccount,
  scansPath,
  verifiedAccount,
  verifyPath,
} from "./fixtures";
import { apiError, bodyOf, calls, fetchMock, json, on, onSequence, resetRoutes } from "./testing";

beforeEach(() => {
  resetRoutes();
  vi.stubGlobal("fetch", fetchMock);
  setToken("jwt-test", 900);
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  clearToken();
  setUnauthorizedHandler(null);
});

function renderView(role: Role = "admin") {
  return render(<CloudAccountsView orgId={ORG} role={role} />);
}

async function openConnect() {
  fireEvent.click(await screen.findByRole("button", { name: "Connect AWS account" }));
  return screen.getByRole("region", { name: "Connect an AWS account" });
}

function fillDetails(accountId: string, name: string) {
  fireEvent.change(screen.getByLabelText("AWS account ID"), { target: { value: accountId } });
  fireEvent.change(screen.getByLabelText("Name in DataShield"), { target: { value: name } });
  fireEvent.click(screen.getByRole("button", { name: "Continue" }));
}

describe("CloudAccountsView: account list", () => {
  it("lists accounts with status, last scan and open findings", async () => {
    on("GET", accountsPath, () =>
      json(200, [scannedAccount, { ...pendingAccount, id: "a-2", name: "Staging", account_id: "210987654321" }]),
    );
    renderView("viewer");

    const table = await screen.findByRole("table", { name: "Connected cloud accounts" });
    const rows = within(table).getAllByRole("row");
    expect(rows).toHaveLength(3);

    const prod = within(rows[1]);
    expect(prod.getByRole("link", { name: "Production" })).toHaveAttribute("href", `/orgs/${ORG}/cloud/${ACCOUNT}`);
    expect(prod.getByText(AWS_ID)).toBeInTheDocument();
    expect(prod.getByText("Connected")).toBeInTheDocument();
    expect(prod.getByText("30 minutes ago")).toBeInTheDocument();
    expect(prod.getByText("Finished")).toBeInTheDocument();
    expect(prod.getByText("2 high")).toBeInTheDocument();
    expect(prod.getByText("1 medium")).toBeInTheDocument();
    expect(prod.getByText("2 low")).toBeInTheDocument();

    const staging = within(rows[2]);
    expect(staging.getByText("Setup not finished")).toBeInTheDocument();
    expect(staging.getByText("never")).toBeInTheDocument();

    // Members read; only owners and admins get the write buttons.
    expect(screen.queryByRole("button", { name: "Connect AWS account" })).not.toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Finish setup/ })).not.toBeInTheDocument();
  });

  it("shows an empty state", async () => {
    on("GET", accountsPath, () => json(200, []));
    renderView("viewer");
    expect(await screen.findByRole("heading", { name: "No cloud accounts yet" })).toBeInTheDocument();
    expect(screen.getByText(/Ask an organization admin or owner/)).toBeInTheDocument();
  });

  it("shows a load error with a retry", async () => {
    onSequence("GET", accountsPath, [() => apiError(500, "internal", "Server broke"), () => json(200, [])]);
    renderView();
    expect(await screen.findByRole("alert")).toHaveTextContent("Couldn't load cloud accounts: Server broke");
    fireEvent.click(screen.getByRole("button", { name: "Try again" }));
    expect(await screen.findByRole("heading", { name: "No cloud accounts yet" })).toBeInTheDocument();
  });
});

describe("CloudAccountsView: connect flow", () => {
  it("checks the account ID and name before saving", async () => {
    on("GET", accountsPath, () => json(200, []));
    renderView("owner");
    await openConnect();

    fillDetails("12345", "");
    expect(screen.getByText("An AWS account ID is exactly 12 digits.")).toBeInTheDocument();
    expect(screen.getByText(/Enter a name for this account/)).toBeInTheDocument();
    expect(screen.getByLabelText("AWS account ID")).toHaveAttribute("aria-invalid", "true");

    fillDetails("12345678901a", "Prod");
    expect(screen.getByText("An AWS account ID is exactly 12 digits.")).toBeInTheDocument();
    expect(calls("POST", accountsPath)).toHaveLength(0);
  });

  it("creates the account (dashes allowed) and shows the role setup with copy buttons", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal("navigator", { ...navigator, clipboard: { writeText } });
    on("GET", accountsPath, () => json(200, []));
    on("POST", accountsPath, () => json(201, pendingAccount));
    renderView();
    await openConnect();

    fillDetails("1234-5678-9012", "  Production ");
    expect(await screen.findByRole("heading", { name: /Step 2 of 3/ })).toBeInTheDocument();
    expect(bodyOf(calls("POST", accountsPath)[0])).toEqual({ provider: "aws", account_id: AWS_ID, name: "Production" });

    expect(screen.getByTestId("external-id")).toHaveTextContent("ds-0123456789abcdef0123456789abcdef");
    expect(screen.getByTestId("trust-policy")).toHaveTextContent('"sts:ExternalId": "ds-0123456789abcdef');
    expect(screen.getByTestId("permissions-policy")).toHaveTextContent('"s3:GetBucketPolicy"');
    expect(screen.getByText("DataShieldReadOnly")).toBeInTheDocument();

    fireEvent.click(screen.getByRole("button", { name: "Copy external ID" }));
    await waitFor(() => expect(writeText).toHaveBeenLastCalledWith("ds-0123456789abcdef0123456789abcdef"));
    fireEvent.click(screen.getByRole("button", { name: "Copy trust policy" }));
    await waitFor(() =>
      expect(JSON.parse(writeText.mock.lastCall?.[0] as string)).toEqual(pendingAccount.setup.trust_policy),
    );
    fireEvent.click(screen.getByRole("button", { name: "Copy permissions policy" }));
    await waitFor(() =>
      expect(JSON.parse(writeText.mock.lastCall?.[0] as string)).toEqual(pendingAccount.setup.permissions_policy),
    );
    fireEvent.click(screen.getByRole("button", { name: "Copy CloudFormation template" }));
    await waitFor(() => expect(writeText).toHaveBeenLastCalledWith(cloudformationYaml));

    // The new account also shows in the list behind the panel.
    expect(screen.getByRole("table", { name: "Connected cloud accounts" })).toHaveTextContent("Production");
  });

  it("explains a duplicate account", async () => {
    on("GET", accountsPath, () => json(200, []));
    on("POST", accountsPath, () => apiError(409, "conflict", "exists"));
    renderView();
    await openConnect();
    fillDetails(AWS_ID, "Production");
    expect(await screen.findByRole("alert")).toHaveTextContent("already connected to this organization");
  });

  it("checks the role ARN belongs to the same account", async () => {
    on("GET", accountsPath, () => json(200, [pendingAccount]));
    renderView();
    fireEvent.click(await screen.findByRole("button", { name: "Finish setup of Production" }));
    const arn = screen.getByLabelText("Role ARN");

    fireEvent.change(arn, { target: { value: "not-an-arn" } });
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(screen.getByText(/A role ARN looks like arn:aws:iam::123456789012:role\/DataShieldReadOnly/)).toBeInTheDocument();

    fireEvent.change(arn, { target: { value: "arn:aws:iam::999999999999:role/DataShieldReadOnly" } });
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));
    expect(screen.getByText(/This role is in account 999999999999, not 123456789012/)).toBeInTheDocument();
    expect(fetchMock.mock.calls.filter(([, init]) => init?.method === "PATCH")).toHaveLength(0);
  });

  it("saves the ARN, verifies, and shows a plain error when the role can't be used", async () => {
    on("GET", accountsPath, () => json(200, [pendingAccount]));
    on("PATCH", accountPath, () => json(200, { ...pendingAccount, role_arn: ROLE_ARN }));
    on("POST", verifyPath, () => json(200, failedAccount));
    renderView();
    fireEvent.click(await screen.findByRole("button", { name: "Finish setup of Production" }));
    fireEvent.change(screen.getByLabelText("Role ARN"), { target: { value: ` ${ROLE_ARN} ` } });
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));

    const result = await screen.findByRole("region", { name: "Connection check" });
    expect(within(result).getByText("Can't connect")).toBeInTheDocument();
    expect(within(result).getByRole("alert")).toHaveTextContent("AccessDenied on AssumeRole: check the trust policy");
    expect(bodyOf(calls("PATCH", accountPath)[0])).toEqual({ role_arn: ROLE_ARN });
    expect(calls("POST", verifyPath)).toHaveLength(1);
    expect(screen.queryByRole("button", { name: "Scan now" })).not.toBeInTheDocument();
  });

  it("shows the coverage list after a successful verify, without saving an unchanged ARN", async () => {
    on("GET", accountsPath, () => json(200, [failedAccount]));
    on("POST", verifyPath, () => json(200, verifiedAccount));
    renderView();
    fireEvent.click(await screen.findByRole("button", { name: "Finish setup of Production" }));
    expect(screen.getByLabelText("Role ARN")).toHaveValue(ROLE_ARN);
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));

    const coverage = await screen.findByRole("table", { name: "Permission coverage" });
    const rows = within(coverage).getAllByRole("row").slice(1);
    expect(rows.map((r) => r.textContent)).toEqual([
      "s3:GetBucketPolicyAllowedPublic bucket check",
      "iam:GenerateCredentialReportDeniedAccess key and MFA checks",
    ]);
    expect(screen.getByText(/1 permission is missing/)).toBeInTheDocument();
    expect(calls("PATCH", accountPath)).toHaveLength(0);
    expect(screen.getByRole("heading", { name: "Step 3 of 3: Scan" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Scan now" })).toBeInTheDocument();
  });

  it("shows the API's message when verify itself fails", async () => {
    on("GET", accountsPath, () => json(200, [failedAccount]));
    on("POST", verifyPath, () => apiError(504, "timeout", "AWS didn't answer in time. Try again."));
    renderView();
    fireEvent.click(await screen.findByRole("button", { name: "Finish setup of Production" }));
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));
    await waitFor(() => expect(screen.getByText("AWS didn't answer in time. Try again.")).toBeInTheDocument());
  });
});

describe("CloudAccountsView: scan polling", () => {
  it("polls the scan every 3 seconds while queued or running, then stops", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    on("GET", accountsPath, () => json(200, [failedAccount]));
    on("POST", verifyPath, () => json(200, verifiedAccount));
    on("POST", scansPath, () => json(202, queuedScan));
    onSequence("GET", scanPath(), [() => json(200, runningScan), () => json(200, finishedScan)]);
    renderView();
    fireEvent.click(await screen.findByRole("button", { name: "Finish setup of Production" }));
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));
    fireEvent.click(await screen.findByRole("button", { name: "Scan now" }));

    expect(await screen.findByText("Queued")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Scanning…" })).toBeDisabled();
    expect(calls("GET", scanPath())).toHaveLength(0);

    await act(() => vi.advanceTimersByTimeAsync(3000));
    expect(calls("GET", scanPath())).toHaveLength(1);
    expect(await screen.findByText("Running")).toBeInTheDocument();
    expect(screen.getByText(/Now: IAM users\./)).toBeInTheDocument();

    await act(() => vi.advanceTimersByTimeAsync(3000));
    expect(calls("GET", scanPath())).toHaveLength(2);
    expect(await screen.findByText(/2 buckets, 2 identities/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Scan now" })).toBeEnabled();

    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(calls("GET", scanPath())).toHaveLength(2);
  });

  it("stops polling when the page is left", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    on("GET", accountsPath, () => json(200, [failedAccount]));
    on("POST", verifyPath, () => json(200, verifiedAccount));
    on("POST", scansPath, () => json(202, queuedScan));
    on("GET", scanPath(), () => json(200, runningScan));
    const { unmount } = renderView();
    fireEvent.click(await screen.findByRole("button", { name: "Finish setup of Production" }));
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));
    fireEvent.click(await screen.findByRole("button", { name: "Scan now" }));
    await screen.findByText("Queued");

    await act(() => vi.advanceTimersByTimeAsync(3000));
    expect(calls("GET", scanPath())).toHaveLength(1);
    unmount();
    await act(() => vi.advanceTimersByTimeAsync(10_000));
    expect(calls("GET", scanPath())).toHaveLength(1);
  });

  it("follows the running scan when one is already queued", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    on("GET", accountsPath, () => json(200, [failedAccount]));
    on("POST", verifyPath, () => json(200, verifiedAccount));
    on("POST", scansPath, () => apiError(409, "conflict", "A scan is already queued"));
    on("GET", scansPath, () => json(200, [runningScan]));
    on("GET", scanPath(), () => json(200, finishedScan));
    renderView();
    fireEvent.click(await screen.findByRole("button", { name: "Finish setup of Production" }));
    fireEvent.click(screen.getByRole("button", { name: "Verify" }));
    fireEvent.click(await screen.findByRole("button", { name: "Scan now" }));

    expect(await screen.findByText("Running")).toBeInTheDocument();
    await act(() => vi.advanceTimersByTimeAsync(3000));
    expect(await screen.findByText("Finished")).toBeInTheDocument();
  });
});
