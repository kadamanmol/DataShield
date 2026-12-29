import type { NextConfig } from "next";

// Where the Next.js server forwards /api/* (server side only; never sent to the browser).
const backendUrl = (process.env.BACKEND_URL || "http://localhost:8000").replace(/\/+$/, "");

// The control plane URL that devices use. It goes into the enroll command shown to admins.
// Defaults to BACKEND_URL; set NEXT_PUBLIC_AGENT_SERVER_URL when devices reach the API at a
// different address (for example the public https URL). Read at build time.
const agentServerUrl = (process.env.NEXT_PUBLIC_AGENT_SERVER_URL || backendUrl).replace(/\/+$/, "");

const nextConfig: NextConfig = {
  poweredByHeader: false,
  env: {
    NEXT_PUBLIC_AGENT_SERVER_URL: agentServerUrl,
  },
  async rewrites() {
    // Same-origin proxy to the backend, so the backend needs no CORS change.
    return [{ source: "/api/:path*", destination: `${backendUrl}/:path*` }];
  },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "no-referrer" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Content-Security-Policy", value: "frame-ancestors 'none'" },
        ],
      },
    ];
  },
};

export default nextConfig;
