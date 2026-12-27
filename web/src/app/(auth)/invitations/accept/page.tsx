import type { Metadata } from "next";
import type { Health, Me } from "@/api/types";
import { Problem } from "@/components/page/load";
import { SignedOut } from "@/components/page/signed-out";
import { Invitation } from "@/features/onboarding/invitation";
import { read } from "@/server/controller";

export const metadata: Metadata = { title: "Your invitation" };

export default async function InvitationPage() {
  const [me, health] = await Promise.all([read<Me>("/api/v1/me"), read<Health>("/api/v1/health")]);
  if (!me.ok && me.error.status !== 401) {
    return (
      <SignedOut title="Your invitation">
        <Problem fault={me.error} what="who is signed in" inside />
      </SignedOut>
    );
  }
  return (
    <SignedOut>
      <Invitation me={me.ok ? (me.value.email ?? me.value.username ?? me.value.user) : null} github={health.ok && health.value.github_sign_in} />
    </SignedOut>
  );
}
