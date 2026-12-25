import type { Metadata } from "next";
import { Register } from "@/features/onboarding/register";
import { AuthPage } from "@/ui/auth-page";
import { Link } from "@/ui/link";

export const metadata: Metadata = { title: "Create an account" };

export default function RegisterPage() {
  return (
    <AuthPage>
      <Register />
      <p className="mt-6 text-small">
        Already have an account?{" "}
        <Link href="/login" className="underline">
          Sign in
        </Link>
      </p>
    </AuthPage>
  );
}
