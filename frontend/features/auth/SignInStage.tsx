"use client";

import { OrbStage } from "@/components/OrbStage";

const noStrings = () => [];

/** The orb beside the sign-in form. */
export function SignInStage({ children }: { children: React.ReactNode }) {
  return (
    <OrbStage connect={noStrings} className="signin-stage" label="DataShield">
      <div data-node="orb" className="signin-orb" aria-hidden="true" />
      {children}
    </OrbStage>
  );
}
