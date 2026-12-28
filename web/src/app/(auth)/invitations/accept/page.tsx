import type { Metadata } from "next";
import type { Me, SignInWays } from "@/api/types";
import { Problem } from "@/components/page/load";
import { SignedOut } from "@/components/page/signed-out";
import { Invitation } from "@/features/onboarding/invitation";
import { signInStart } from "@/lib/github-app";
import { read } from "@/server/controller";

export const metadata: Metadata = { title: "Your invitation" };

export default async function InvitationPage() {
  const [me, ways] = await Promise.all([read<Me>("/api/v1/me"), read<SignInWays>("/api/v1/sign-in")]);
  if (!me.ok && me.error.status !== 401) {
    return (
      <SignedOut title="Your invitation">
        <Problem fault={me.error} what="who is signed in" inside />
      </SignedOut>
    );
  }
  return (
    <SignedOut>
      <Invitation me={me.ok ? (me.value.email ?? me.value.username ?? me.value.user) : null} github={ways.ok ? signInStart(ways.value.github) : null} />
    </SignedOut>
  );
}
