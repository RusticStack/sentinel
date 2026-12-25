"use client";
import { useEffect, useRef, useState } from "react";
import { explain, post, postPublic } from "@/api/browser";
import type { Accepted, Delivery } from "@/api/types";
import { emailProblem } from "@/lib/fields";
import { tooMany } from "@/lib/format";
import { takeFragmentToken } from "@/lib/one-time";
import { Button, buttonLook } from "@/ui/button";
import { Callout } from "@/ui/callout";
import { Field } from "@/ui/field";
import { CurrentPassword, FormProblem, useForm } from "@/ui/form";
import { Link } from "@/ui/link";
import { PhaseTitle } from "@/ui/phase-title";
import { CheckEmail } from "./check-email";

type Phase = "reading" | "ready" | "confirmed" | "joined" | "spent" | "ask";

const TITLES: Record<Phase, string> = {
  reading: "Confirm your address",
  ready: "Confirm your address",
  confirmed: "Your address is confirmed",
  joined: "You are in",
  spent: "This link cannot be used",
  ask: "Get a new confirmation link",
};

/** The person signed in here, if anybody is; `pending` is their address while it waits for confirmation. */
export type Reader = { name: string; pending: string | null } | null;

export function VerifyEmail({ me }: { me: Reader }) {
  const [phase, setPhase] = useState<Phase>("reading");
  const token = useRef<string | null>(null);
  useEffect(() => {
    token.current = takeFragmentToken("verification") ?? token.current;
    setPhase(token.current ? "ready" : "ask");
  }, []);
  return (
    <>
      <PhaseTitle>{TITLES[phase]}</PhaseTitle>
      <div className="mt-3 space-y-4">
        {phase === "ready" ? (
          <ConfirmForm me={me} token={token} onDone={setPhase} />
        ) : phase === "confirmed" || phase === "joined" ? (
          <>
            <p>{phase === "joined" ? "The address is confirmed and the invitation is accepted. You now belong to the organization." : "It is now how you sign in and receive invitations."}</p>
            <Link href={me ? "/" : "/login?reason=confirmed"} className={buttonLook("primary", "w-full")}>
              {me ? "Go to runs" : "Sign in"}
            </Link>
          </>
        ) : phase === "reading" ? (
          <p role="status" className="text-quiet">
            Reading the link…
          </p>
        ) : (
          <>
            {phase === "spent" ? (
              <p>A link works once and for 24 hours, and a newer one replaces it. If you confirmed the address already, sign in. Otherwise ask for a new link.</p>
            ) : null}
            <Resend me={me} />
          </>
        )}
      </div>
    </>
  );
}

function ConfirmForm({ me, token, onDone }: { me: Reader; token: { current: string | null }; onDone: (phase: Phase) => void }) {
  // A mailbox alone proves nothing: anybody can sign up with somebody else's address. The account's own session does.
  const [asks, setAsks] = useState(!me);
  const { form, busy, problems } = useForm(async ({ password = "" }) => {
    if (asks && !password) return { password: "Enter the password of the account you are confirming." };
    const body = { token: token.current, ...(password ? { password } : null) };
    const result = await (me && !asks ? post<{ joined: boolean }> : postPublic<{ joined: boolean }>)("/api/v1/email/verify", body);
    if (result.ok) {
      token.current = null;
      return onDone(result.value.joined ? "joined" : "confirmed");
    }
    const { error } = result;
    if (error.status === 429) return { form: tooMany(error) };
    if (error.code === "invalid_request") return onDone("spent");
    if (error.details?.reason !== "not_owner") return { form: explain(error) };
    if (asks) return { password: "That is not the password of the account this link belongs to. The link still works, so try again." };
    setAsks(true);
    return { form: "This link belongs to another account than the one you are signed in to. Enter that account's password to confirm its address." };
  });
  return (
    <form {...form} className="space-y-4">
      {asks ? (
        <>
          <p>Enter the password you chose for this account. It shows that the account is yours, and not only the mailbox.</p>
          <CurrentPassword label="Password" name="password" error={problems.password} />
        </>
      ) : (
        <p>
          Confirm the address for the account you are signed in to, <strong className="break-words">{me?.name}</strong>.
        </p>
      )}
      <FormProblem>{problems.form}</FormProblem>
      <Button type="submit" look="primary" busy={busy} className="w-full">
        {busy ? "Confirming…" : "Confirm my address"}
      </Button>
    </form>
  );
}

function Resend({ me }: { me: Reader }) {
  const [sent, setSent] = useState<{ email: string; by: Delivery } | null>(null);
  const { form, busy, problems } = useForm(async ({ email = "", password = "" }) => {
    if (me?.pending) {
      const result = await post<Accepted>("/api/v1/me/email/resend");
      if (result.ok) return setSent({ email: me.pending, by: result.value.verification });
      if (result.error.status === 409) return { form: "No address of yours is waiting for confirmation any more." };
      return { form: result.error.status === 429 ? tooMany(result.error) : explain(result.error) };
    }
    const found = { email: emailProblem(email), password: password ? null : "Enter the password you signed up with." };
    if (found.email || found.password) return found;
    const result = await postPublic<Accepted>("/api/v1/email/resend", { email: email.trim(), password });
    if (result.ok) return setSent({ email: email.trim(), by: result.value.verification });
    return { form: result.error.status === 429 ? tooMany(result.error) : explain(result.error) };
  });
  if (sent) {
    return (
      <Callout role="status">
        <CheckEmail {...sent} />
      </Callout>
    );
  }
  if (me && !me.pending) return <p>No address of the account you are signed in to is waiting for confirmation.</p>;
  return (
    <form {...form} className="space-y-4">
      {me ? (
        <p>
          A new link goes to <strong className="break-words">{me.pending}</strong>.
        </p>
      ) : (
        <>
          <p>Enter what you signed up with. The link goes to that address.</p>
          <Field label="Email address" error={problems.email}>
            {(wiring) => <input {...wiring} name="email" type="email" autoComplete="username" autoCapitalize="none" spellCheck={false} className="field" />}
          </Field>
          <CurrentPassword label="Password" name="password" error={problems.password} />
        </>
      )}
      <FormProblem>{problems.form}</FormProblem>
      <Button type="submit" look="primary" busy={busy} className="w-full">
        {busy ? "Sending…" : "Send a new link"}
      </Button>
    </form>
  );
}
