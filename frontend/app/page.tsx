"use client";

import { useRouter } from "next/navigation";
import { useEffect } from "react";

import { getToken } from "@/lib/auth";

export default function Home() {
  const router = useRouter();
  useEffect(() => {
    router.replace(getToken() ? "/orgs" : "/login");
  }, [router]);
  return (
    <main id="main" className="container">
      <p className="muted" role="status">
        Loading…
      </p>
    </main>
  );
}
