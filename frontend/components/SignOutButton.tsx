"use client";

import { useRouter } from "next/navigation";

import { logout } from "@/lib/api";

export function SignOutButton() {
  const router = useRouter();
  return (
    <button
      type="button"
      className="button button-small"
      onClick={() => {
        logout();
        router.replace("/login");
      }}
    >
      Sign out
    </button>
  );
}
