import { fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, it, vi } from "vitest";

vi.mock("next/navigation", () => ({
  useRouter: () => ({ replace: vi.fn() }),
  useSearchParams: () => new URLSearchParams(),
}));

import { LoginForm } from "./LoginForm";

afterEach(() => vi.unstubAllGlobals());

it("says when to try again after too many attempts", async () => {
  const message = "Too many sign-in attempts. Please try again in 5 minutes.";
  vi.stubGlobal(
    "fetch",
    vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ error: { code: "rate_limited", message, request_id: "r1" } }), {
        status: 429,
        headers: { "Content-Type": "application/json", "Retry-After": "290" },
      }),
    ),
  );
  render(<LoginForm />);
  fireEvent.change(screen.getByLabelText("Email"), { target: { value: "a@example.com" } });
  fireEvent.change(screen.getByLabelText("Password"), { target: { value: "wrong-password" } });
  fireEvent.click(screen.getByRole("button", { name: "Sign in" }));
  expect(await screen.findByRole("alert")).toHaveTextContent(message);
  expect(screen.getByRole("button", { name: "Sign in" })).toBeEnabled();
});
