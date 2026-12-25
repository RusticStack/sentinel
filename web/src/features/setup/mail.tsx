"use client";
import { useState } from "react";
import { explain, postPublic } from "@/api/browser";
import type { MailTest } from "@/api/types";
import { emailProblem } from "@/lib/fields";
import { tooMany } from "@/lib/format";
import { Button } from "@/ui/button";
import { Callout } from "@/ui/callout";
import { Copy } from "@/ui/copy";
import { Field } from "@/ui/field";
import { FormProblem, useForm } from "@/ui/form";

const LINES = ["SENTINEL_RESEND_API_KEY_FILE=/etc/sentinel/resend-key", "SENTINEL_EMAIL_FROM=Sentinel <sentinel@example.com>"];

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
        <p>
          Sentinel can email invitations and confirmation links through Resend. It is not set up on this controller, and it does not have to be: without it
          you hand the links over yourself.
        </p>
        <details className="rounded-panel border border-edge px-4 py-3">
          <summary className="font-semibold">Turn email on</summary>
          <ol className="mt-3 list-decimal space-y-3 pl-5">
            <li>
              Put the Resend API key into <code className="font-mono text-small">/etc/sentinel/resend-key</code>, readable only by the account that runs the
              controller.
            </li>
            <li>
              Add these to the controller's environment, with a sender on a domain that is verified in Resend.
              <ul className="mt-2 space-y-2">
                {LINES.map((line) => (
                  <li key={line} className="flex flex-wrap items-center gap-2">
                    <code className="min-w-0 flex-1 basis-56 rounded-control bg-surface px-3 py-1.5 font-mono text-small break-words">{line}</code>
                    <Copy text={line} what={line.split("=")[0]!} />
                  </li>
                ))}
              </ul>
            </li>
            <li>Restart the controller. That makes a new setup token. Your answers stay in this tab.</li>
          </ol>
        </details>
      </>
    );
  }
  return (
    <form {...form} className="space-y-4">
      <p>The controller has a Resend key and a sender. Send yourself a message to see that they work. You can also go on without.</p>
      <div className="flex flex-wrap items-start gap-3">
        <Field label="Send a test to" error={problems.to} className="min-w-0 flex-1 basis-64">
          {(wiring) => <input {...wiring} name="to" type="email" defaultValue={to} autoComplete="email" autoCapitalize="none" spellCheck={false} className="field" />}
        </Field>
        <Button type="submit" busy={busy} className="mt-6">
          {busy ? "Sending…" : "Send"}
        </Button>
      </div>
      <FormProblem>{problems.form}</FormProblem>
      <div role="status" className="empty:hidden">
        {result?.sent ? (
          <Callout tone="pass">
            <p>Resend took the message. Check that it arrives, also in the spam folder.</p>
          </Callout>
        ) : result ? (
          <Callout tone="warn" title={FAILED[result.failure]}>
            {result.reason && result.failure !== "not_configured" ? <p className="break-words">The answer was: {result.reason}</p> : null}
            <p>You can finish the setup without email and put this right later.</p>
          </Callout>
        ) : null}
      </div>
    </form>
  );
}
