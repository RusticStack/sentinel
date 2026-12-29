"use client";
import type { Route } from "next";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { SignIn } from "@/app/(auth)/login/sign-in";
import { explain, post } from "@/api/browser";
import type { InvitationOutcome } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { FormProblem } from "@/components/form/form-problem";
import { useForm } from "@/components/form/use-form";
import { Lead, Phase, Reading } from "@/components/page/phase";
import { ForgetOrganization } from "@/components/shell/forget";
import { Button, buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { tooMany } from "@/lib/format";
import { organizationHref } from "@/lib/places";
import { stashInvitation, takeFragmentToken, unstashInvitation } from "@/lib/one-time";
import { keep, WAY_COOKIE } from "@/lib/sign-in-way";
import { CheckEmail } from "./check-email";
import { type SignedUp, SignUp } from "./sign-up";

const HERE = "/invitations/accept";

type State = { phase: "reading" | "missing" | "ready" | "unusable" } | { phase: "not-for-you"; organization: string } | { phase: "done"; outcome: InvitationOutcome } | ({ phase: "signed-up" } & SignedUp);

function titleOf(state: State): string {
  if (state.phase === "missing") return "Open the whole link";
  if (state.phase === "not-for-you") return "Platform administrators join another way";
  if (state.phase === "unusable") return "This invitation cannot be used";
  if (state.phase === "signed-up") return "Confirm your address to join";
  if (state.phase !== "done") return "You are invited";
  const { outcome } = state;
  if (outcome.status === "joined") return `You joined ${outcome.tenant}`;
  if (outcome.status === "already_member") return "You are already a member";
  return outcome.status === "verification_sent" ? "Confirm your address to join" : "The invitation is accepted";
}

export function Invitation({ me, github }: { me: string | null; github: string | null }) {
  const [state, setState] = useState<State>({ phase: "reading" });
  const token = useRef<string | null>(null);
  useEffect(() => {
    // Taken out of storage on every visit, also when the address brings its own.
    const waiting = unstashInvitation();
    token.current = takeFragmentToken("invitation") ?? waiting ?? token.current;
    setState({ phase: token.current ? "ready" : "missing" });
  }, []);
  const stash = () => {
    if (token.current) stashInvitation(token.current);
  };

  return (
    <Phase title={titleOf(state)}>{body()}</Phase>
  );

  function body(): ReactNode {
    switch (state.phase) {
      case "reading":
        return <Reading>Reading the invitation…</Reading>;
      case "missing":
        return (
          <p>
            Part of the link is missing. Open it again from your invitation, or copy all of it into the address bar. It ends with{" "}
            <code className="font-mono text-xs">#token=</code> and a long code.
          </p>
        );
      case "ready":
        return me ? (
          <Accept me={me} token={token.current!} onLeave={stash} onDone={setState} />
        ) : (
          <Arrive github={github} token={token.current!} onLeave={stash} onSignedUp={(result) => setState({ phase: "signed-up", ...result })} />
        );
      case "signed-up":
        return <CheckEmail email={state.email} by={state.by} joining />;
      case "unusable":
        return (
          <>
            <p>It may have expired, been used or been withdrawn. Or it was sent to another address than the one your account has confirmed.</p>
            <p>If you have another account, sign in with that one and open the link again. Otherwise ask whoever invited you for a new invitation.</p>
            <GoOn>Go to the overview</GoOn>
          </>
        );
      case "not-for-you":
        return (
          <>
            <p>An invitation made on the controller's machine does not work for your account, because you administer the platform. You join {state.organization} on its page instead, with a reason that the audit keeps.</p>
            <p>The invitation is not used up. It still works for somebody else.</p>
            <GoOn href={`${organizationHref(state.organization, "")}?join` as Route}>{`Join ${state.organization}`}</GoOn>
          </>
        );
      case "done":
        if (state.outcome.status === "verification_sent") return <CheckEmail by={state.outcome.verification} joining />;
        return (
          <>
            <p>{state.outcome.status === "already_member" ? "Your account belongs to this organization. The invitation was not used up." : "You now see the runs of its repositories."}</p>
            <GoOn>Go to the overview</GoOn>
          </>
        );
    }
  }
}

const GoOn = ({ href = "/", children }: { href?: Route; children: string }) => (
  <Link href={href} className={buttonVariants({ variant: "primary", size: "lg", className: "w-full" })}>
    {children}
  </Link>
);

function Accept({ me, token, onLeave, onDone }: { me: string; token: string; onLeave: () => void; onDone: (state: State) => void }) {
  const { form, busy, problems, setProblems } = useForm(async () => {
    const result = await post<InvitationOutcome>("/api/v1/invitations/accept", { token });
    if (result.ok) return onDone({ phase: "done", outcome: result.value });
    const { reason, tenant } = result.error.details ?? {};
    if (reason === "platform_administrator" && typeof tenant === "string") return onDone({ phase: "not-for-you", organization: tenant });
    if (result.error.status === 404) return onDone({ phase: "unusable" });
    return { form: result.error.status === 429 ? tooMany(result.error) : explain(result.error) };
  });

  async function switchAccount() {
    const result = await post("/api/v1/logout");
    if (!result.ok && result.error.status !== 401) return setProblems({ form: `You are still signed in. ${explain(result.error)}` });
    keep(WAY_COOKIE, "", 0);
    onLeave();
    location.assign(HERE + location.search);
  }

  return (
    <form {...form} className="flex flex-col gap-4">
      <Lead>
        You can join an organization on this deployment as <strong className="font-medium text-foreground wrap-anywhere">{me}</strong>. An invitation sent to an email address is only
        for the account that holds this address.
      </Lead>
      <FormProblem>{problems.form}</FormProblem>
      <BusyButton type="submit" variant="primary" size="lg" busy={busy} className="mt-1 w-full">
        {busy ? "Accepting…" : "Accept the invitation"}
      </BusyButton>
      <Button size="lg" className="-mt-1.5 w-full" onClick={switchAccount}>
        Use another account
      </Button>
    </form>
  );
}

function Arrive({ github, token, onLeave, onSignedUp }: { github: string | null; token: string; onLeave: () => void; onSignedUp: (result: SignedUp) => void }) {
  const [known, setKnown] = useState(false);
  return (
    <>
      <ForgetOrganization />
      <Lead>{known ? "Sign in to accept the invitation." : "Create an account with the address the invitation was sent to."}</Lead>
      {known ? <SignIn next={HERE} github={github ? [{ href: github, last: false }] : []} onLeave={onLeave} /> : <SignUp invitation={token} onDone={onSignedUp} />}
      <Button size="lg" className="-mt-1.5 w-full" onClick={() => setKnown(!known)}>
        {known ? "I have no account yet" : "I already have an account"}
      </Button>
    </>
  );
}
