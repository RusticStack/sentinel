import type { Metadata } from "next";
import type { SetupStatus } from "@/api/types";
import { Wizard } from "@/features/setup/wizard";
import { read } from "@/server/controller";
import { AuthPage } from "@/ui/auth-page";
import { buttonLook } from "@/ui/button";
import { Link } from "@/ui/link";
import { Problem } from "@/ui/load";

export const metadata: Metadata = { title: "Set up Sentinel" };

export default async function SetupPage() {
  const setup = await read<SetupStatus>("/api/v1/setup");
  if (setup.ok && setup.value.open) {
    return (
      <AuthPage wide>
        <Wizard mail={setup.value.mail_configured} />
      </AuthPage>
    );
  }
  return (
    <AuthPage>
      <h1 className="mt-6 text-title">{setup.ok ? "Sentinel is set up" : "Set up Sentinel"}</h1>
      <div className="mt-3 space-y-5">
        {setup.ok ? (
          <>
            <p>This deployment has its administrator, so there is nothing to do here.</p>
            <Link href="/login" className={buttonLook("primary", "w-full")}>
              Sign in
            </Link>
          </>
        ) : (
          <Problem fault={setup.error} what="whether setup is open" />
        )}
      </div>
    </AuthPage>
  );
}
