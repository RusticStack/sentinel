import type { Metadata } from "next";
import { cookies, headers } from "next/headers";
import { redirect } from "next/navigation";
import type { SetupStatus, SignInWays } from "@/api/types";
import { Problem } from "@/components/page/load";
import { Note } from "@/components/page/note";
import { HelpLink } from "@/components/page/help-link";
import { SignedOut } from "@/components/page/signed-out";
import { ForgetOrganization } from "@/components/shell/forget";
import { signInStart, signInWays } from "@/lib/github-app";
import { sameOriginPath } from "@/lib/path";
import { codeOf, githubWays, WAY_COOKIE } from "@/lib/sign-in-way";
import { read } from "@/server/controller";
import { SignIn } from "./sign-in";

export const metadata: Metadata = { title: "Sign in" };

const REASONS: Record<string, string> = {
  "signed-out": "You are signed out.",
  ended: "Your session has ended. Sign in to go on.",
  "password-changed": "Your password is changed, and every session and app of your account is signed out. Sign in with the new one.",
  confirmed: "Your address is confirmed. Sign in with it and your password.",
};

export default async function LoginPage({ searchParams }: PageProps<"/login">) {
  const { next, reason, organization } = await searchParams;
  const last = (await cookies()).get(WAY_COOKIE)?.value;
  // An address in the link says which organization is meant. Without one, it can be the one of the last time.
  const remembered = codeOf(organization) ? null : codeOf(last);
  const [me, ways, own, setup, incoming] = await Promise.all([
    read("/api/v1/me"),
    read<SignInWays>(signInWays(organization)),
    remembered ? read<SignInWays>(signInWays(remembered)) : null,
    read<SetupStatus>("/api/v1/setup"),
    headers(),
  ]);
  // Where somebody wanted to go who went to GitHub and is still signed out.
  const returned = incoming.get("x-sentinel-github");
  const destination = sameOriginPath(next ?? (returned && decodeURIComponent(returned)));
  if (me.ok) redirect(destination as "/");
  // Nobody can sign in before there is an administrator. When this could not be read, signing in says why.
  if (setup.ok && setup.value.open) redirect("/setup");
  // As the browser's address bar has it, so that somebody who runs several of these sees which one asks, and that it is not a copy.
  const host = incoming.get("host") ?? "";
  const said = typeof reason === "string" ? REASONS[reason] : undefined;
  const github = ways.ok ? githubWays(last, own?.ok ? signInStart(own.value.github) : null, signInStart(ways.value.github)) : [];
  return (
    <SignedOut
      title={/^[\w.:[\]-]{1,255}$/.test(host) ? `Sign in to ${host}` : "Sign in"}
      note={
        said ? (
          <Note>{said}</Note>
        ) : returned !== null ? (
          <Note warn>
            <strong className="font-medium text-foreground">GitHub did not sign you in.</strong> Only a GitHub account that is linked to a Sentinel account can. Sign in with your password and link it on your account page, or
            ask an administrator for an invitation.
          </Note>
        ) : null
      }
      help={
        <>
          <HelpLink href="/register">Create an account</HelpLink>
          <HelpLink href="/verify-email">No confirmation email?</HelpLink>
        </>
      }
    >
      <ForgetOrganization />
      {ways.ok ? <SignIn next={destination} github={github} /> : <Problem fault={ways.error} what="the sign-in options" inside />}
      {ways.ok && !github.length ? (
        <p className="mt-4 text-xs text-muted-foreground">Does your organization sign in with GitHub? It has a sign-in address of its own. Open that one, or ask whoever invited you for it.</p>
      ) : null}
    </SignedOut>
  );
}
