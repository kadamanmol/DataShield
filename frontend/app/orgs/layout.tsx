import { RequireAuth } from "@/components/RequireAuth";

export default function SignedInLayout({ children }: { children: React.ReactNode }) {
  return (
    <div className="page">
      <div className="frame">
        <RequireAuth>{children}</RequireAuth>
      </div>
    </div>
  );
}
