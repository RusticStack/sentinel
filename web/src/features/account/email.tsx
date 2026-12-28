"use client";
import { useState } from "react";
import type { Fault } from "@/api/loaded";
import type { Accepted, Delivery } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { useChange, why } from "@/components/form/use-change";
import { useForm } from "@/components/form/use-form";
import { Alert } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { emailProblem } from "@/lib/fields";
import { tooMany } from "@/lib/format";
import { FORM, Standing } from "./setting";
import { useUnfold } from "./use-unfold";

const refusal = (fault: Fault) => (fault.status === 429 ? tooMany(fault) : why(fault));

export function EmailAddress({ email, confirmed }: { email: string | null; confirmed: boolean }) {
  const { busy, send } = useChange();
  const { open, place, turn } = useUnfold();
  const [sent, setSent] = useState<{ to: string; by: Delivery } | null>(null);
  const [refused, setRefused] = useState<string | null>(null);

  const { form, problems, setProblems } = useForm(async ({ email: wanted = "" }) => {
    const to = wanted.trim();
    const problem = emailProblem(to) ?? (confirmed && to.toLowerCase() === email ? "This is your address already." : null);
    if (problem) return { email: problem };
    setSent(null);
    setRefused(null);
    const result = await send<Accepted>("change", "/api/v1/me/email", { body: { email: to } });
    if (!result.ok) return result.error.code === "invalid_request" ? { email: "The controller does not accept this address. Check it for typing mistakes." } : { form: refusal(result.error) };
    setSent({ to, by: result.value.verification });
    turn(false);
  });

  async function resend() {
    setSent(null);
    setRefused(null);
    const result = await send<Accepted>("resend", "/api/v1/me/email/resend", { body: {} });
    if (result.ok) setSent({ to: email!, by: result.value.verification });
    else setRefused(result.error.status === 409 ? "No address is waiting for confirmation any more. Reload the page." : refusal(result.error));
  }

  return (
    <div ref={place} className="flex flex-col gap-3">
      <Standing
        action={
          open ? null : (
            <Button size="sm" onClick={() => turn(true)}>
              {email ? "Change address" : "Add an address"}
            </Button>
          )
        }
      >
        {email ? (
          <>
            {email}
            {confirmed ? null : <span className="text-warn">, not confirmed</span>}
          </>
        ) : (
          <span className="text-muted-foreground">None. With one you can sign in by it, and organizations can invite you.</span>
        )}
      </Standing>
      {email && !confirmed && !open ? (
        <Standing
          action={
            <BusyButton size="sm" busy={busy === "resend"} onClick={resend}>
              {busy === "resend" ? "Sending…" : "Send the link again"}
            </BusyButton>
          }
        >
          <span className="text-muted-foreground">Open the link that was sent to it. Until then you cannot sign in with it.</span>
        </Standing>
      ) : null}
      <FormProblem>{refused}</FormProblem>
      {open ? (
        <form {...form} aria-label="Change address" className={FORM}>
          <Field label={email ? "New address" : "Address"} error={problems.email} hint={confirmed ? "The current one stays in use until you open the link sent to the new one." : null}>
            {(wiring) => <Input {...wiring} name="email" type="email" autoComplete="email" autoCapitalize="none" spellCheck={false} />}
          </Field>
          <FormProblem>{problems.form}</FormProblem>
          <div className="flex flex-wrap gap-2">
            <BusyButton type="submit" variant="primary" busy={busy === "change"}>
              {busy === "change" ? "Sending…" : "Send the link"}
            </BusyButton>
            <Button
              onClick={() => {
                setProblems({});
                turn(false);
              }}
            >
              Cancel
            </Button>
          </div>
        </form>
      ) : null}
      <div role="status" className="max-w-[72ch] empty:hidden">
        {sent ? (
          <Alert>
            {sent.by === "email" ? (
              <p>
                If <strong className="font-medium break-words">{sent.to}</strong> can be used here, a link is on its way to it. Open it within 24 hours.
              </p>
            ) : (
              <p>
                No email is sent from here. Ask an administrator for the link to <strong className="font-medium break-words">{sent.to}</strong>. They make it on the controller's machine with{" "}
                <code className="font-mono text-xs">sentinel admin account email-link</code>.
              </p>
            )}
          </Alert>
        ) : null}
      </div>
    </div>
  );
}
