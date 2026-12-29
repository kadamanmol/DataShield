"use client";

import { useEffect, useRef } from "react";

import { CopyButton } from "@/components/CopyButton";
import { enrollCommand } from "@/lib/config";
import { formatDateTime, formatRelative } from "@/lib/format";
import type { EnrollmentToken } from "@/lib/types";

interface Props {
  token: EnrollmentToken;
  serverUrl?: string;
  onDone: () => void;
}

/** Shows a one-time enrollment token. Once dismissed it is gone: the server keeps only a hash. */
export function EnrollmentTokenPanel({ token, serverUrl, onDone }: Props) {
  const headingRef = useRef<HTMLHeadingElement>(null);
  const command = enrollCommand(token.token, serverUrl);

  useEffect(() => {
    headingRef.current?.focus();
  }, []);

  return (
    <section className="panel panel-highlight" aria-labelledby="enroll-token-heading">
      <h2 id="enroll-token-heading" ref={headingRef} tabIndex={-1}>
        Enroll a device
      </h2>
      <p>
        <strong>This token is shown only once.</strong> Copy it now. It works for one device and
        expires {formatRelative(token.expires_at)} (
        <time dateTime={token.expires_at}>{formatDateTime(token.expires_at)}</time>).
      </p>

      <div className="field-row">
        <span className="field-label" id="enroll-token-label">
          Enrollment token
        </span>
        <code className="code-block" aria-labelledby="enroll-token-label" data-testid="enrollment-token">
          {token.token}
        </code>
        <CopyButton value={token.token} label="Copy enrollment token" />
      </div>

      <div className="field-row">
        <span className="field-label" id="enroll-command-label">
          Run this on the device
        </span>
        <code className="code-block" aria-labelledby="enroll-command-label" data-testid="enroll-command">
          {command}
        </code>
        <CopyButton value={command} label="Copy enroll command" />
      </div>

      <p className="muted small">
        To keep the token out of your shell history, set it in the{" "}
        <code>DATASHIELD_ENROLLMENT_TOKEN</code> environment variable and leave out{" "}
        <code>--token</code>.
      </p>

      <button type="button" className="button" onClick={onDone}>
        Done, hide the token
      </button>
    </section>
  );
}
