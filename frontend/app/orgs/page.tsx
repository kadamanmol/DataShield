import { SignOutButton } from "@/components/SignOutButton";
import { OrganizationList } from "@/features/orgs/OrganizationList";

export const metadata = { title: "Organizations · DataShield" };

export default function OrganizationsPage() {
  return (
    <main id="main" className="solo">
      <OrganizationList />
      <p>
        <SignOutButton />
      </p>
    </main>
  );
}
