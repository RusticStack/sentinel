import type { Metadata } from "next";
import type { Health, Me } from "@/api/types";
import { Invitation } from "@/features/onboarding/invitation";
import { read } from "@/server/controller";
import { AuthPage } from "@/ui/auth-page";
import { Problem } from "@/ui/load";

export const metadata: Metadata = { title: "Your invitation" };

export default async function InvitationPage() {
  const [me, health] = await Promise.all([read<Me>("/api/v1/me"), read<Health>("/api/v1/health")]);
  return (
    <AuthPage>
      {me.ok || me.error.status === 401 ? (
        <Invitation me={me.ok ? (me.value.email ?? me.value.username ?? me.value.user) : null} github={health.ok && health.value.github_sign_in} />
      ) : (
        <>
          <h1 className="mt-6 mb-4 text-title">Your invitation</h1>
          <Problem fault={me.error} what="who is signed in" />
        </>
      )}
    </AuthPage>
  );
}
