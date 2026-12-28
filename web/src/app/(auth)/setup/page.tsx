import type { Metadata } from "next";
import type { SetupStatus } from "@/api/types";
import { Problem } from "@/components/page/load";
import { SignedOut } from "@/components/page/signed-out";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { SetupWizard } from "@/features/setup/wizard";
import { read } from "@/server/controller";

export const metadata: Metadata = { title: "Set up Sentinel" };

export default async function SetupPage() {
  const setup = await read<SetupStatus>("/api/v1/setup");
  if (!setup.ok) {
    return (
      <SignedOut title="Set up Sentinel">
        <Problem fault={setup.error} what="whether setup is open" inside />
      </SignedOut>
    );
  }
  if (setup.value.open) {
    return (
      <SignedOut wide>
        <SetupWizard mail={setup.value.mail_configured} />
      </SignedOut>
    );
  }
  return (
    <SignedOut title="Sentinel is set up" lead="This deployment has its administrator, so there is nothing to do here.">
      <Link href="/login" className={buttonVariants({ variant: "primary", size: "lg", className: "w-full" })}>
        Sign in
      </Link>
    </SignedOut>
  );
}
