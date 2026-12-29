/** How a device sends its first scan (the agent's `scan` command, or the background `run`). */
export function ScanHint() {
  return (
    <ol>
      <li>
        On the device, run <code>datashield-agent scan</code>. It finds the AI tools and the folders they can
        reach, looks there for secrets and uploads the result. Add <code>--dry-run</code> to see the counts first
        without uploading anything.
      </li>
      <li>
        The agent running in the background (<code>datashield-agent run</code>) also scans when it starts and
        every 6 hours.
      </li>
    </ol>
  );
}
