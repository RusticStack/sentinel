import type { Metadata } from "next";
import type { Me } from "@/api/types";
import { HelpLink } from "@/components/page/help-link";
import { SignedOut } from "@/components/page/signed-out";
import { VerifyEmail } from "@/features/onboarding/verify-email";
import { read } from "@/server/controller";

export const metadata: Metadata = { title: "Confirm your address" };

export default async function VerifyEmailPage() {
  const me = await read<Me>("/api/v1/me");
  return (
    <SignedOut help={me.ok ? <HelpLink href="/account">Your account</HelpLink> : <HelpLink href="/login">Sign in</HelpLink>}>
      <VerifyEmail me={me.ok ? { name: me.value.email ?? me.value.username ?? me.value.user, pending: me.value.email_verified ? null : me.value.email } : null} />
    </SignedOut>
  );
}
