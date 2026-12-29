import Link from "next/link";

import { RequireAuth } from "@/components/RequireAuth";
import { SignOutButton } from "@/components/SignOutButton";

export default function SignedInLayout({ children }: { children: React.ReactNode }) {
  return (
    <>
      <header className="topbar">
        <Link href="/orgs" className="brand">
          DataShield
        </Link>
        <SignOutButton />
      </header>
      <main id="main" className="container">
        <RequireAuth>{children}</RequireAuth>
      </main>
    </>
  );
}
