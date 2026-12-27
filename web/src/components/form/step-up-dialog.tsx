"use client";
import { useEffect, useState } from "react";
import { explain, get, post } from "@/api/browser";
import type { Loaded } from "@/api/loaded";
import type { Security } from "@/api/types";
import { Load } from "@/components/page/load";
import { Button, buttonVariants } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { tooMany } from "@/lib/format";
import { BusyButton } from "./busy-button";
import { Field } from "./field";
import { FormProblem } from "./form-problem";
import { ForAccount } from "./password";
import { useForm } from "./use-form";

type Method = "totp" | "recovery" | "password";

/** Asked for by a few changes on a few pages, so it is fetched with the first of them. */
export default function StepUpDialog({ onDone }: { onDone: (confirmed: boolean) => void }) {
  const [security, setSecurity] = useState<Loaded<Security> | null>(null);
  const read = () => void get<Security>("/api/v1/me/security").then(setSecurity);
  useEffect(read, []);
  return (
    <Dialog open onOpenChange={(open) => open || onDone(false)}>
      <DialogContent>
        {security ? (
          <Load of={security} what="how you can confirm it" inside onRetry={read}>
            {({ mfa, password }) =>
              mfa.enrolled || password ? (
                <Proof initial={mfa.enrolled ? "totp" : "password"} onDone={onDone} />
              ) : (
                <>
                  <DialogHeader>
                    <DialogTitle>Confirm that it is you</DialogTitle>
                    <DialogDescription>
                      This change needs an authenticator app. Your account signs in with GitHub and has no password to ask for instead. Set the app up on
                      your account page, then do this again.
                    </DialogDescription>
                  </DialogHeader>
                  <DialogFooter>
                    <Button onClick={() => onDone(false)}>Not now</Button>
                    <a href="/account#second-factor" className={buttonVariants({ variant: "primary" })}>
                      Set up the app
                    </a>
                  </DialogFooter>
                </>
              )
            }
          </Load>
        ) : (
          <>
            <DialogHeader>
              <DialogTitle>Confirm that it is you</DialogTitle>
            </DialogHeader>
            <div role="status" className="flex flex-col gap-3">
              <span className="sr-only">Reading how you can confirm it</span>
              <Skeleton className="h-10" />
              <Skeleton className="h-8" />
            </div>
          </>
        )}
      </DialogContent>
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
    <form {...form} className="flex flex-col gap-4">
      <DialogHeader>
        <DialogTitle>Confirm that it is you</DialogTitle>
        <DialogDescription>This change asks for a proof. It then counts for a few minutes, for other changes too.</DialogDescription>
      </DialogHeader>
      {method === "password" ? <ForAccount name="" /> : null}
      <Field
        key={method}
        label={LABELS[method]}
        error={problems.proof}
        hint={method === "password" ? null : "Five wrong tries end your session."}
        aside={
          initial === "totp" ? (
            <button
              type="button"
              className="text-muted-foreground underline hover:text-foreground"
              onClick={() => {
                setProblems({});
                setMethod(method === "totp" ? "recovery" : "totp");
              }}
            >
              {method === "totp" ? "Use a recovery code" : "Use the app"}
            </button>
          ) : null
        }
      >
        {(wiring) => (
          <Input
            {...wiring}
            name="proof"
            type={method === "password" ? "password" : "text"}
            autoComplete={method === "password" ? "current-password" : method === "totp" ? "one-time-code" : "off"}
            inputMode={method === "totp" ? "numeric" : undefined}
            autoCapitalize="none"
            spellCheck={false}
            className={method === "password" ? "" : "font-mono"}
          />
        )}
      </Field>
      <FormProblem>{problems.form}</FormProblem>
      <DialogFooter>
        <Button onClick={() => onDone(false)}>Cancel</Button>
        <BusyButton type="submit" variant="primary" busy={busy}>
          {busy ? "Checking…" : "Confirm"}
        </BusyButton>
      </DialogFooter>
    </form>
  );
}
