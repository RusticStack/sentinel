"use client";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { SignIn } from "@/app/(auth)/login/sign-in";
import { explain, post } from "@/api/browser";
import type { InvitationOutcome } from "@/api/types";
import { tooMany } from "@/lib/format";
import { stashInvitation, takeFragmentToken, unstashInvitation } from "@/lib/one-time";
import { Button, buttonLook } from "@/ui/button";
import { FormProblem, useForm } from "@/ui/form";
import { Link } from "@/ui/link";
import { PhaseTitle } from "@/ui/phase-title";
import { CheckEmail } from "./check-email";
import { type SignedUp, SignUp } from "./sign-up";

const HERE = "/invitations/accept";

type State = { phase: "reading" | "missing" | "ready" | "unusable" } | { phase: "done"; outcome: InvitationOutcome } | ({ phase: "signed-up" } & SignedUp);

function titleOf(state: State): string {
  if (state.phase === "missing") return "Open the whole link";
  if (state.phase === "unusable") return "This invitation cannot be used";
  if (state.phase === "signed-up") return "Confirm your address to join";
  if (state.phase !== "done") return "You are invited";
  const { outcome } = state;
  if (outcome.status === "joined") return `You joined ${outcome.tenant}`;
  if (outcome.status === "already_member") return "You are already a member";
  return outcome.status === "verification_sent" ? "Confirm your address to join" : "The invitation is accepted";
}

export function Invitation({ me, github }: { me: string | null; github: boolean }) {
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
    <>
      <PhaseTitle>{titleOf(state)}</PhaseTitle>
      <div className="mt-3 space-y-4">{body()}</div>
    </>
  );

  function body(): ReactNode {
    switch (state.phase) {
      case "reading":
        return (
          <p role="status" className="text-quiet">
            Reading the invitation…
          </p>
        );
      case "missing":
        return (
          <p>
            Part of the link is missing. Open it again from your invitation, or copy all of it into the address bar. It ends with{" "}
            <code className="font-mono text-small">#token=</code> and a long code.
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
            <GoOn>Go to runs</GoOn>
          </>
        );
      case "done":
        if (state.outcome.status === "verification_sent") return <CheckEmail by={state.outcome.verification} joining />;
        return (
          <>
            <p>{state.outcome.status === "already_member" ? "Your account belongs to this organization. The invitation was not used up." : "You now see the runs of its repositories."}</p>
            <GoOn>Go to runs</GoOn>
          </>
        );
    }
  }
}

const GoOn = ({ children }: { children: string }) => (
  <Link href="/" className={buttonLook("primary", "w-full")}>
    {children}
  </Link>
);

function Accept({ me, token, onLeave, onDone }: { me: string; token: string; onLeave: () => void; onDone: (state: State) => void }) {
  const { form, busy, problems, setProblems } = useForm(async () => {
    const result = await post<InvitationOutcome>("/api/v1/invitations/accept", { token });
    if (result.ok) return onDone({ phase: "done", outcome: result.value });
    if (result.error.status === 404) return onDone({ phase: "unusable" });
    return { form: result.error.status === 429 ? tooMany(result.error) : explain(result.error) };
  });

  async function switchAccount() {
    const result = await post("/api/v1/logout");
    if (!result.ok && result.error.status !== 401) return setProblems({ form: `You are still signed in. ${explain(result.error)}` });
    onLeave();
    location.assign(HERE);
  }

  return (
    <form {...form} className="space-y-4">
      <p>
        You can join an organization on this deployment as <strong className="break-words">{me}</strong>. An invitation sent to an email address is only
        for the account that holds this address.
      </p>
      <FormProblem>{problems.form}</FormProblem>
      <Button type="submit" look="primary" busy={busy} className="w-full">
        {busy ? "Accepting…" : "Accept the invitation"}
      </Button>
      <Button className="w-full" onClick={switchAccount}>
        Use another account
      </Button>
    </form>
  );
}

function Arrive({ github, token, onLeave, onSignedUp }: { github: boolean; token: string; onLeave: () => void; onSignedUp: (result: SignedUp) => void }) {
  const [known, setKnown] = useState(false);
  return (
    <>
      <p>{known ? "Sign in to accept the invitation." : "Create an account with the address the invitation was sent to."}</p>
      {known ? <SignIn next={HERE} github={github} onLeave={onLeave} /> : <SignUp invitation={token} onDone={onSignedUp} />}
      <button type="button" className="min-h-6 text-small underline" onClick={() => setKnown(!known)}>
        {known ? "I have no account yet" : "I already have an account"}
      </button>
    </>
  );
}
