"use client";
import { useState } from "react";
import { explain, postPublic } from "@/api/browser";
import type { MailTest } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { useForm } from "@/components/form/use-form";
import { Command, Disclosure } from "@/components/page/disclosure";
import { CircleCheckIcon, TriangleAlertIcon } from "@/components/ui/icons";
import { Input } from "@/components/ui/input";
import { emailProblem } from "@/lib/fields";
import { tooMany } from "@/lib/format";

const SETTINGS = `[mail]
api_key_file = "/etc/sentinel/resend-key"
from = "Sentinel <sentinel@example.com>"`;

const FAILED: Record<Extract<MailTest, { sent: false }>["failure"], string> = {
  not_configured: "The controller has no Resend key and sender, so nothing was sent.",
  invalid_settings: "Nothing can be sent to this address. Check it.",
  transient: "Resend did not answer or asked to wait. Try again in a moment.",
  permanent: "Resend refused the message. Check the key, and that the sender's domain is verified there.",
};

export function MailStep({
  configured,
  token,
  to,
  onTokenRefused,
  onClosed,
}: {
  configured: boolean;
  token: string;
  to: string;
  onTokenRefused: () => void;
  onClosed: () => void;
}) {
  const [result, setResult] = useState<MailTest | null>(null);
  const { form, busy, problems } = useForm(async (values) => {
    const address = values.to ?? "";
    const problem = emailProblem(address);
    if (problem) return { to: problem };
    setResult(null);
    const answer = await postPublic<MailTest>("/api/v1/setup/mail-test", { token, to: address.trim() });
    if (answer.ok) return setResult(answer.value);
    const { error } = answer;
    if (error.status === 404) return onClosed();
    if (error.details?.reason === "setup_token") return onTokenRefused();
    return { form: error.status === 429 ? tooMany(error) : explain(error) };
  });

  if (!configured) {
    return (
      <>
        <p>No email is set up on this controller, and it does not have to be.</p>
        <Disclosure title="Turn email on">
          <ol className="flex list-decimal flex-col gap-3 pl-4 marker:text-faint">
            <li>
              Put the Resend API key into <code className="font-mono text-foreground">/etc/sentinel/resend-key</code>, readable only by the account that runs the controller.
            </li>
            <li>
              <p className="mb-2">
                Add this to <code className="font-mono text-foreground">/etc/sentinel/server.toml</code>, with a sender on a domain that is verified in Resend.
              </p>
              <Command>{SETTINGS}</Command>
            </li>
            <li>
              Restart <code className="font-mono text-foreground">sentinel-server</code>. That makes a new setup token. Your answers stay in this tab.
            </li>
          </ol>
        </Disclosure>
      </>
    );
  }
  return (
    <form {...form} className="flex flex-col gap-3">
      <p>The controller has a Resend key and a sender. A message to yourself shows whether they work.</p>
      <Field label="Send a test to" error={problems.to}>
        {(wiring) => (
          <div className="flex gap-2">
            <Input large {...wiring} name="to" type="email" defaultValue={to} autoComplete="email" autoCapitalize="none" spellCheck={false} />
            <BusyButton type="submit" size="lg" busy={busy}>
              {busy ? "Sending…" : "Send"}
            </BusyButton>
          </div>
        )}
      </Field>
      <FormProblem>{problems.form}</FormProblem>
      <div role="status" className="empty:hidden">
        {result?.sent ? (
          <p className="flex items-start gap-2.5">
            <CircleCheckIcon className="mt-0.5 size-4 shrink-0 text-pass" />
            Resend took the message. Check that it arrives, also in the spam folder.
          </p>
        ) : result ? (
          <div className="flex items-start gap-2.5">
            <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warn" />
            <div className="min-w-0">
              <p>{FAILED[result.failure]}</p>
              <p className="wrap-anywhere text-muted-foreground">
                {result.reason && result.failure !== "not_configured" ? `The answer was: ${result.reason}. ` : ""}You can go on without email and put this right later.
              </p>
            </div>
          </div>
        ) : null}
      </div>
    </form>
  );
}
