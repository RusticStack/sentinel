import type { Metadata } from "next";
import { HelpLink } from "@/components/page/help-link";
import { SignedOut } from "@/components/page/signed-out";
import { Register } from "@/features/onboarding/register";

export const metadata: Metadata = { title: "Create an account" };

export default function RegisterPage() {
  return (
    <SignedOut
      help={
        <>
          <HelpLink href="/login">Sign in</HelpLink>
          <HelpLink href="/verify-email">No confirmation email?</HelpLink>
        </>
      }
    >
      <Register />
    </SignedOut>
  );
}
