// The control plane URL that the agent on a device talks to (goes into the enroll command).
// Set at build time by next.config.ts from NEXT_PUBLIC_AGENT_SERVER_URL or BACKEND_URL.
export const AGENT_SERVER_URL: string =
  process.env.NEXT_PUBLIC_AGENT_SERVER_URL || "http://localhost:8000";

export function enrollCommand(token: string, serverUrl: string = AGENT_SERVER_URL): string {
  return `datashield-agent enroll --server ${serverUrl} --token ${token}`;
}
