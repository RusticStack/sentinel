import type { Metadata } from "next";
import type { Grants, Security } from "@/api/types";
import type { ReactNode } from "react";
import { Apps } from "@/features/account/apps";
import { EmailAddress } from "@/features/account/email";
import { GithubLink } from "@/features/account/github";
import { ChangePassword } from "@/features/account/password";
import { SecondFactor } from "@/features/account/second-factor";
import { accountName, chosenName } from "@/lib/account-name";
import { read, session } from "@/server/controller";
import { Copy } from "@/ui/copy";
import { Load, Problem } from "@/ui/load";
import { Section } from "@/ui/section";

export const metadata: Metadata = { title: "Account" };

export default async function AccountPage({ searchParams }: PageProps<"/account">) {
  const [current, security, grants, query] = await Promise.all([
    session(),
    read<Security>("/api/v1/me/security"),
    read<Grants>("/api/v1/grants"),
    searchParams,
  ]);
  // The layout has shown why.
  if (!current.ok) return null;
  const { me } = current.value;
  const name = accountName(me);
  return (
    <div className="mx-auto max-w-page px-4 pt-6 pb-10 lg:px-6">
      <h1 className="text-title">Account</h1>
      <dl className="mt-4 mb-7 flex flex-wrap gap-x-10 gap-y-3">
        {chosenName(me) ? <Fact label="User name">{me.username}</Fact> : null}
        {me.super_admin ? <Fact label="Role">Platform administrator</Fact> : null}
        <Fact label="Account ID, for an administrator who adds you to an organization">
          <span className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <code className="font-mono text-small break-all">{me.user}</code>
            <Copy text={me.user} what="the account ID" />
          </span>
        </Fact>
      </dl>

      <Section id="email" title="Email address" lead="You can sign in with it, and organizations can invite it.">
        <EmailAddress email={me.email} confirmed={me.email_verified} />
      </Section>
      {security.ok ? (
        <Protection account={name} security={security.value} returned={query.github === "linked"} />
      ) : (
        <Section id="protection" title="Password, authenticator app and GitHub">
          <Problem fault={security.error} what="how your account is protected" />
        </Section>
      )}
      <Section id="apps" title="Sessions and apps" lead="Command lines and tools you signed in to act as you, within the permissions you gave them.">
        <Load of={grants} what="the apps that act as you">
          {({ grants: list }) => <Apps grants={list} />}
        </Load>
      </Section>
    </div>
  );
}

function Protection({ account, security, returned }: { account: string; security: Security; returned: boolean }) {
  const { password, mfa, identities, github_link } = security;
  return (
    <>
      <Section id="password" title="Password">
        {password ? (
          <ChangePassword account={account} asksForCode={mfa.enrolled} />
        ) : (
          <p>Your account has no password. You sign in with GitHub.</p>
        )}
      </Section>
      <Section
        id="second-factor"
        title="Authenticator app"
        lead="A code from your phone confirms changes that matter: administration, service credentials, your password. A stolen session cannot make them without it."
      >
        <SecondFactor account={account} password={password} {...mfa} />
      </Section>
      <Section id="github" title="GitHub" lead="Sign in with your GitHub account, and join the organizations whose members GitHub knows.">
        <GithubLink
          linked={identities.find(({ provider }) => provider === "github")?.linked_ms ?? null}
          offered={github_link}
          returned={returned}
        />
      </Section>
    </>
  );
}

function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-small text-quiet">{label}</dt>
      <dd className="break-words">{children}</dd>
    </div>
  );
}
