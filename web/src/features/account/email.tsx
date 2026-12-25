"use client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { explain, post } from "@/api/browser";
import type { Fault, Loaded } from "@/api/loaded";
import type { Accepted, Delivery } from "@/api/types";
import { emailProblem } from "@/lib/fields";
import { tooMany } from "@/lib/format";
import { Button } from "@/ui/button";
import { Callout } from "@/ui/callout";
import { Field } from "@/ui/field";
import { FormProblem, useForm } from "@/ui/form";
import { withStepUp } from "@/ui/step-up";

const refusal = (fault: Fault) => (fault.status === 429 ? tooMany(fault) : explain(fault));

export function EmailAddress({ email, confirmed }: { email: string | null; confirmed: boolean }) {
  const router = useRouter();
  const [sent, setSent] = useState<{ to: string; by: Delivery } | null>(null);
  const [resending, setResending] = useState(false);

  function take(result: Loaded<Accepted>, to: string) {
    if (!result.ok) return;
    setSent({ to, by: result.value.verification });
    router.refresh();
  }

  const change = useForm(async ({ email: wanted = "" }) => {
    const to = wanted.trim();
    const problem = emailProblem(to) ?? (confirmed && to.toLowerCase() === email ? "This is your address already." : null);
    if (problem) return { email: problem };
    setSent(null);
    const result = await withStepUp(() => post<Accepted>("/api/v1/me/email", { email: to }));
    take(result, to);
    if (result.ok) return change.form.ref.current?.reset();
    return result.error.code === "invalid_request" ? { email: "The controller does not accept this address. Check it for typing mistakes." } : { form: refusal(result.error) };
  });

  async function resend() {
    setResending(true);
    setSent(null);
    const result = await post<Accepted>("/api/v1/me/email/resend");
    setResending(false);
    take(result, email!);
    change.setProblems(result.ok ? {} : { form: result.error.status === 409 ? "No address is waiting for confirmation any more. Reload the page." : refusal(result.error) });
  }

  return (
    <>
      {email ? (
        <p>
          <strong className="break-words">{email}</strong>, {confirmed ? "confirmed" : <span className="text-warn">not confirmed</span>}
        </p>
      ) : (
        <p>Your account has no address.</p>
      )}
      {email && !confirmed ? (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
          <p className="min-w-0 flex-1 basis-64 text-quiet">Open the link that was sent to it. Until then you cannot sign in with it.</p>
          <Button busy={resending} onClick={resend}>
            {resending ? "Sending…" : "Send the link again"}
          </Button>
        </div>
      ) : null}
      <form {...change.form} className="space-y-3">
        <Field
          label={email ? "New address" : "Address"}
          error={change.problems.email}
          hint={confirmed ? "The current one stays in use until you open the link sent to the new one." : null}
        >
          {(wiring) => <input {...wiring} name="email" type="email" autoComplete="email" autoCapitalize="none" spellCheck={false} className="field" />}
        </Field>
        <FormProblem>{change.problems.form}</FormProblem>
        <Button type="submit" busy={change.busy}>
          {change.busy ? "Sending…" : email ? "Change address" : "Add address"}
        </Button>
      </form>
      <div role="status" className="empty:hidden">
        {sent ? (
          <Callout>
            {sent.by === "email" ? (
              <p>
                If <strong className="break-words">{sent.to}</strong> can be used here, a link is on its way to it. Open it within 24 hours.
              </p>
            ) : (
              <p>
                This deployment sends no email. Ask an administrator for the link to <strong className="break-words">{sent.to}</strong>. They make it on
                the controller's host with <code className="font-mono text-small">sentinel admin account email-link</code>.
              </p>
            )}
          </Callout>
        ) : null}
      </div>
    </>
  );
}
