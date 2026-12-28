import type { Metadata } from "next";
import type { Grants, Security, Sessions as SessionList } from "@/api/types";
import { WithRail } from "@/components/page/layouts";
import { Load, Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Fact, Facts, Section } from "@/components/page/section";
import { CopyButton } from "@/components/run/copy-button";
import { TopBar } from "@/components/shell/top-bar";
import { buttonVariants } from "@/components/ui/button";
import { EmailAddress } from "@/features/account/email";
import { GithubLink } from "@/features/account/github";
import { ChangePassword } from "@/features/account/password";
import { SecondFactor } from "@/features/account/second-factor";
import { Setting, Standing } from "@/features/account/setting";
import { Apps, Sessions } from "@/features/account/signed-in";
import { accountName, chosenName } from "@/lib/account-name";
import { read, session } from "@/server/controller";

export const metadata: Metadata = { title: "Account" };

/** The controller lists this many at most. */
const LISTED = 100;

export default async function AccountPage({ searchParams }: PageProps<"/account">) {
  const at = Date.now();
  const [current, security, grants, sessions, query] = await Promise.all([
    session(),
    read<Security>("/api/v1/me/security"),
    read<Grants>("/api/v1/grants"),
    read<SessionList>("/api/v1/me/sessions"),
    searchParams,
  ]);
  if (!current.ok) return null; // The frame says why.
  const { me } = current.value;
  const name = accountName(me);
  return (
    <>
      <TopBar page="Account" />
      <PageHead title="Account" facts={me.super_admin ? "You are an administrator of the platform." : null} />
      <WithRail
        rail={
          <Section title="Who you are">
            <Facts>
              {chosenName(me) ? <Fact label="User name">{me.username}</Fact> : null}
              <Fact label="Account ID" mono>
                <span className="break-all">{me.user}</span>
              </Fact>
            </Facts>
            <div className="flex flex-col items-start gap-3 px-(--gutter) pb-4 text-muted-foreground">
              <p>An administrator can add you to an organization by the ID.</p>
              <CopyButton text={me.user} size="sm">
                Copy the ID
              </CopyButton>
            </div>
          </Section>
        }
      >
        <div className="not-first:border-t [&>:first-child]:border-t-0">
          {security.ok && security.value.organization ? (
            <Setting title="Your account">
              <p>
                You signed in through the GitHub App of {security.value.organization}, so this session reaches only {security.value.organization}.{" "}
                <span className="text-muted-foreground">Sign in with your password to change your email address, your password, the authenticator app or the GitHub accounts you sign in with.</span>
              </p>
            </Setting>
          ) : (
            <Setting title="Email address" lead="You can sign in with it, and organizations can invite it.">
              <EmailAddress email={me.email} confirmed={me.email_verified} />
            </Setting>
          )}
          {security.ok ? (
            security.value.organization ? null : <Protection account={name} security={security.value} returned={query.github === "linked" ? (typeof query.app === "string" ? query.app : null) : undefined} />
          ) : (
            <Setting title="Password and authenticator app">
              <Problem inside fault={security.error} what="how your account is protected" />
            </Setting>
          )}
        </div>
        <Section title="Browsers">
          {sessions.ok && sessions.value.sessions.length ? (
            <Sessions sessions={sessions.value.sessions} />
          ) : (
            <div className="px-(--gutter) pb-4">
              {sessions.ok || sessions.error.status === 404 ? <p className="max-w-[72ch] text-muted-foreground">Sentinel cannot show yet in which browsers you are signed in. To sign out all of them, change your password.</p> : <Problem inside fault={sessions.error} what="where you are signed in" />}
            </div>
          )}
        </Section>
        <Section title="Apps" className={sessions.ok ? "border-t-0!" : ""}>
          <Load of={grants} what="the apps that act as you">
            {({ grants: list }) => {
              const live = list.filter(({ revoked, expires_ms }) => !revoked && expires_ms > at);
              return (
                <>
                  {live.length ? <Apps grants={live} /> : <p className="px-(--gutter) pb-2 text-muted-foreground">No app is signed in as you.</p>}
                  {list.length >= LISTED ? <p className="px-(--gutter) pt-3 text-xs text-muted-foreground">Only the {LISTED} newest sign-ins are looked at. Older ones may still be active.</p> : null}
                </>
              );
            }}
          </Load>
          <div className="px-(--gutter) py-3">
            <Standing
              action={
                <a href="/device" className={buttonVariants({ size: "sm" })}>
                  Enter a device code
                </a>
              }
            >
              <span className="text-muted-foreground">Command lines and tools act as you, within what you allowed them. Signing in one that shows a short code?</span>
            </Standing>
          </div>
        </Section>
      </WithRail>
    </>
  );
}

/** `returned`: through whose App the person was on GitHub just now; null is the shared one. */
function Protection({ account, security, returned }: { account: string; security: Security; returned: string | null | undefined }) {
  const { password, mfa, identities, github_links } = security;
  const linked = new Map(identities.filter(({ provider }) => provider === "github").map(({ organization, linked_ms }) => [organization, linked_ms]));
  const apps = [...new Set([...github_links.map(({ organization }) => organization), ...linked.keys()])];
  return (
    <>
      <Setting title="Password">{password ? <ChangePassword account={account} asksForCode={mfa.enrolled} /> : <Standing>Your account has none. You sign in with GitHub.</Standing>}</Setting>
      <Setting id="second-factor" title="Authenticator app" lead="A code from your phone confirms changes that matter: administration, tokens, your password.">
        <SecondFactor account={account} password={password} {...mfa} />
      </Setting>
      {apps.length ? (
        <Setting title="GitHub" lead="Sign in with your GitHub account, and join the organizations whose members GitHub knows.">
          <div className="flex flex-col gap-5">
            {apps.map((organization) => (
              <GithubLink key={organization} organization={organization} named={apps.length > 1 || organization !== null} linked={linked.get(organization) ?? null} returned={returned === organization} />
            ))}
          </div>
        </Setting>
      ) : null}
    </>
  );
}
