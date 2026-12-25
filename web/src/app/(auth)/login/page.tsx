import type { Metadata } from "next";
import { headers } from "next/headers";
import { redirect } from "next/navigation";
import type { Health, SetupStatus } from "@/api/types";
import { sameOriginPath } from "@/lib/path";
import { read } from "@/server/controller";
import { AuthPage } from "@/ui/auth-page";
import { Callout } from "@/ui/callout";
import { Link } from "@/ui/link";
import { Problem } from "@/ui/load";
import { SignIn } from "./sign-in";

export const metadata: Metadata = { title: "Sign in" };

const REASONS: Record<string, string> = {
  "signed-out": "You are signed out.",
  ended: "Your session has ended. Sign in to go on.",
  "password-changed": "Your password is changed, and every session and app of your account is signed out. Sign in with the new one.",
  confirmed: "Your address is confirmed. Sign in with it and your password.",
};

export default async function LoginPage({ searchParams }: PageProps<"/login">) {
  const { next, reason } = await searchParams;
  const [me, health, setup, incoming] = await Promise.all([
    read("/api/v1/me"),
    read<Health>("/api/v1/health"),
    read<SetupStatus>("/api/v1/setup"),
    headers(),
  ]);
  // Where somebody wanted to go who went to GitHub and is still signed out.
  const github = incoming.get("x-sentinel-github");
  const destination = sameOriginPath(next ?? (github && decodeURIComponent(github)));
  if (me.ok) redirect(destination as "/");
  // Nobody can sign in before there is an administrator. When this could not be read, signing in says why.
  if (setup.ok && setup.value.open) redirect("/setup");
  const said = typeof reason === "string" ? REASONS[reason] : undefined;
  return (
    <AuthPage>
      <h1 className="mt-6 text-title">Sign in</h1>
      {said ? (
        <p role="status" className="mt-3 rounded-panel bg-surface px-3 py-2">
          {said}
        </p>
      ) : github !== null ? (
        <Callout tone="warn" role="status" className="mt-3" title="GitHub did not sign you in">
          <p>
            Only a GitHub account that is linked to a Sentinel account can sign in. Sign in with your password and link it on your account page, or ask
            an administrator for an invitation.
          </p>
        </Callout>
      ) : null}
      <div className="mt-6">
        {health.ok ? (
          <SignIn next={destination} github={health.value.github_sign_in} />
        ) : (
          <Problem fault={health.error} what="the sign-in options" />
        )}
      </div>
      <ul className="mt-6 space-y-1 text-small">
        <li>
          <Link href="/forgot-password" className="inline-block min-h-6 underline">
            Forgot your password?
          </Link>
        </li>
        <li>
          <Link href="/verify-email" className="inline-block min-h-6 underline">
            No confirmation email?
          </Link>
        </li>
        <li>
          <Link href="/register" className="inline-block min-h-6 underline">
            Create an account
          </Link>
        </li>
      </ul>
    </AuthPage>
  );
}
