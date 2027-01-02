import { Suspense } from "react";

import { Icon } from "@/components/Icon";
import { LoginForm } from "@/features/auth/LoginForm";
import { SignInStage } from "@/features/auth/SignInStage";

export const metadata = { title: "Sign in · DataShield" };

export default function LoginPage() {
  return (
    <div className="page">
      <div className="frame">
        <SignInStage>
          <div className="side-brand">
            <Icon name="shield" size={26} />
            DataShield
          </div>
          <p>See which files your company’s AI tools can reach, and what to fix first</p>
        </SignInStage>
        <main id="main" className="signin">
          <Suspense fallback={null}>
            <LoginForm />
          </Suspense>
        </main>
      </div>
    </div>
  );
}
