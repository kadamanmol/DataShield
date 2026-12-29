import { Suspense } from "react";

import { LoginForm } from "@/features/auth/LoginForm";

export const metadata = { title: "Sign in · DataShield" };

export default function LoginPage() {
  return (
    <>
      <header className="topbar">
        <span className="brand">DataShield</span>
      </header>
      <main id="main" className="container">
        <Suspense fallback={null}>
          <LoginForm />
        </Suspense>
      </main>
    </>
  );
}
