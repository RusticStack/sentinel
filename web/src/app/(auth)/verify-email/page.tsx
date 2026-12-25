import type { Metadata } from "next";
import type { Me } from "@/api/types";
import { VerifyEmail } from "@/features/onboarding/verify-email";
import { read } from "@/server/controller";
import { AuthPage } from "@/ui/auth-page";
import { Link } from "@/ui/link";

export const metadata: Metadata = { title: "Confirm your address" };

export default async function VerifyEmailPage() {
  const me = await read<Me>("/api/v1/me");
  return (
    <AuthPage>
      <VerifyEmail me={me.ok ? { name: me.value.email ?? me.value.username ?? me.value.user, pending: me.value.email_verified ? null : me.value.email } : null} />
      <p className="mt-6 text-small">
        <Link href={me.ok ? "/account" : "/login"} className="underline">
          {me.ok ? "Go to your account" : "Back to sign-in"}
        </Link>
      </p>
    </AuthPage>
  );
}
