import { accountStatus, scanStatus } from "@/lib/cloud";
import { formatDateTime, formatRelative } from "@/lib/format";

export function AccountStatusBadge({ status }: { status: string }) {
  const { label, className } = accountStatus(status);
  return <span className={className}>{label}</span>;
}

export function ScanStatusBadge({ status }: { status: string }) {
  const { label, className } = scanStatus(status);
  return <span className={className}>{label}</span>;
}

export function Time({ iso, relative = false }: { iso: string | null | undefined; relative?: boolean }) {
  if (!iso) return <>never</>;
  return (
    <time dateTime={iso} title={formatDateTime(iso)}>
      {relative ? formatRelative(iso) : formatDateTime(iso)}
    </time>
  );
}
