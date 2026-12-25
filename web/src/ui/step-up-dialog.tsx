"use client";
import { useEffect, useState } from "react";
import { explain, get, post } from "@/api/browser";
import type { Loaded } from "@/api/loaded";
import type { Security } from "@/api/types";
import { tooMany } from "@/lib/format";
import { Button, buttonLook } from "./button";
import { Dialog } from "./dialog";
import { Field } from "./field";
import { ForAccount, FormProblem, useForm } from "./form";
import { Load, Skeleton } from "./load";

type Method = "totp" | "recovery" | "password";

export default function StepUpDialog({ onDone }: { onDone: (confirmed: boolean) => void }) {
  const [security, setSecurity] = useState<Loaded<Security> | null>(null);
  const read = () => void get<Security>("/api/v1/me/security").then(setSecurity);
  useEffect(read, []);
  return (
    <Dialog title="Confirm that it is you" onClose={() => onDone(false)}>
      {security ? (
        <div className="mt-2">
          <Load of={security} what="how you can confirm it" onRetry={read}>
            {({ mfa, password }) =>
              mfa.enrolled || password ? (
                <Proof initial={mfa.enrolled ? "totp" : "password"} onDone={onDone} />
              ) : (
                <>
                  <p className="text-quiet">
                    This change needs an authenticator app. Your account signs in with GitHub and has no password to ask for instead. Set the app up on
                    your account page, then do this again.
                  </p>
                  <div className="mt-5 flex flex-wrap justify-end gap-3">
                    <Button onClick={() => onDone(false)}>Not now</Button>
                    <a href="/account#second-factor" className={buttonLook("primary")}>
                      Set up the app
                    </a>
                  </div>
                </>
              )
            }
          </Load>
        </div>
      ) : (
        <Skeleton className="mt-3 h-40" label="Reading how you can confirm it" />
      )}
    </Dialog>
  );
}

const LABELS: Record<Method, string> = { totp: "Code from your authenticator app", recovery: "Recovery code", password: "Your password" };
const MISSING: Record<Method, string> = {
  totp: "Enter the six digits the app shows now.",
  recovery: "Enter one of your recovery codes.",
  password: "Enter your password.",
};
const REFUSED: Record<Method, string> = {
  totp: "That code was not accepted. Wait for the next one, and check that your device's clock is right.",
  recovery: "That code was not accepted. Each recovery code works once.",
  password: "That password was not accepted.",
};

function Proof({ initial, onDone }: { initial: Method; onDone: (confirmed: boolean) => void }) {
  const [method, setMethod] = useState(initial);
  const { form, busy, problems, setProblems } = useForm(async ({ proof = "" }) => {
    const code = method === "totp" ? proof.replace(/\s/g, "") : method === "recovery" ? proof.trim() : proof;
    if (!code || (method === "totp" && !/^\d{6}$/.test(code))) return { proof: MISSING[method] };
    const result = await post("/api/v1/step-up", { method, code });
    if (result.ok) return onDone(true);
    if (result.error.details?.step_up) return { proof: REFUSED[method] };
    return { form: result.error.status === 429 ? tooMany(result.error) : explain(result.error) };
  });
  // The dialog opened before it knew what to ask for.
  useEffect(() => form.ref.current?.querySelector<HTMLInputElement>("[name=proof]")?.focus(), [method, form.ref]);

  return (
    <form {...form}>
      <p className="text-quiet">This change asks for a proof that it is you. The proof then counts for a few minutes, for other changes too.</p>
      <div className="mt-4 space-y-3">
        {method === "password" ? <ForAccount name="" /> : null}
        <Field key={method} label={LABELS[method]} error={problems.proof} hint={method === "password" ? null : "Five wrong tries end your session."}>
          {(wiring) => (
            <input
              {...wiring}
              name="proof"
              type={method === "password" ? "password" : "text"}
              autoComplete={method === "password" ? "current-password" : method === "totp" ? "one-time-code" : "off"}
              inputMode={method === "totp" ? "numeric" : undefined}
              autoCapitalize="none"
              spellCheck={false}
              className={`field ${method === "password" ? "" : "font-mono"}`}
            />
          )}
        </Field>
        <FormProblem>{problems.form}</FormProblem>
        {initial === "totp" ? (
          <button
            type="button"
            className="min-h-6 text-small underline"
            onClick={() => {
              setProblems({});
              setMethod(method === "totp" ? "recovery" : "totp");
            }}
          >
            {method === "totp" ? "Use a recovery code instead" : "Use the authenticator app instead"}
          </button>
        ) : null}
      </div>
      <div className="mt-5 flex flex-wrap justify-end gap-3">
        <Button onClick={() => onDone(false)}>Cancel</Button>
        <Button type="submit" look="primary" busy={busy}>
          {busy ? "Checking…" : "Confirm"}
        </Button>
      </div>
    </form>
  );
}
