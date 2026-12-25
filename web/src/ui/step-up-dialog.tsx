import { type SubmitEvent, useEffect, useRef, useState } from "react";
import { get, post } from "@/api/browser";
import type { Fault, Loaded } from "@/api/loaded";
import type { Me } from "@/api/types";
import { Button } from "./button";
import { Field } from "./field";
import { useProblems } from "./problems";
import { Load, sentence, Skeleton } from "./load";

type Method = "totp" | "recovery" | "password";

const PROOFS = {
  totp: { label: "Code from your authenticator app", hint: "The six digits it shows now.", missing: "Enter the code.", type: "text", autoComplete: "one-time-code", inputMode: "numeric" },
  recovery: { label: "Recovery code", hint: "One of the codes you saved. Each works once.", missing: "Enter a recovery code.", type: "text", autoComplete: "off", inputMode: "text" },
  password: { label: "Your password", hint: undefined, missing: "Enter your password.", type: "password", autoComplete: "current-password", inputMode: "text" },
} as const;

function refusal(method: Method, fault: Fault): string {
  if (fault.status === 401) return "This session has ended. Reload the page and sign in again.";
  if (fault.status === 429) return "Too many attempts. Wait a few seconds, then try again.";
  if (!fault.details?.step_up) return sentence(fault.message);
  if (method === "totp") return "That code was not accepted. Wait for the next one, and check that the device's clock is right.";
  return method === "recovery" ? "That recovery code was not accepted. It may have been used before." : "That password was not accepted.";
}

export default function StepUpDialog({ onClose }: { onClose: (proved: boolean) => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const proved = useRef(false);
  const [able, setAble] = useState<Loaded<Method | null> | null>(null);
  const [asked, setAsked] = useState(0);

  useEffect(() => dialog.current?.showModal(), []);
  useEffect(() => {
    let shown = true;
    void Promise.all([get<Me>("/api/v1/me"), get<{ password: boolean }>("/api/v1/me/security")]).then(([me, security]) => {
      if (!shown) return;
      if (!me.ok) setAble(me);
      else if (me.value.mfa) setAble({ ok: true, value: "totp" });
      else setAble(security.ok ? { ok: true, value: security.value.password ? "password" : null } : security);
    });
    return () => {
      shown = false;
    };
  }, [asked]);

  return (
    <dialog
      ref={dialog}
      onClose={() => onClose(proved.current)}
      aria-labelledby="step-up-title"
      className="m-auto w-[min(26rem,calc(100%-2rem))] rounded-panel border border-edge bg-ground p-5 text-ink"
    >
      <h2 id="step-up-title" className="text-lead">
        Confirm that it is you
      </h2>
      <p className="mt-2 text-quiet">This change needs a fresh proof. It then holds for a few minutes.</p>
      <div className="mt-4">
        {able ? (
          <Load of={able} what="how you can prove it" onRetry={() => setAsked((n) => n + 1)}>
            {(first) =>
              first ? (
                <Proof
                  first={first}
                  onProved={() => {
                    proved.current = true;
                    dialog.current?.close();
                  }}
                  onCancel={() => dialog.current?.close()}
                />
              ) : (
                <>
                  <p>Your account signs in with GitHub and has no password. Set up an authenticator app in your account settings first, then repeat this change.</p>
                  <div className="mt-5 flex justify-end">
                    <Button onClick={() => dialog.current?.close()}>Close</Button>
                  </div>
                </>
              )
            }
          </Load>
        ) : (
          <Skeleton className="h-28" label="Reading how you can prove it" />
        )}
      </div>
    </dialog>
  );
}

function Proof({ first, onProved, onCancel }: { first: Method; onProved: () => void; onCancel: () => void }) {
  const [method, setMethod] = useState(first);
  const [busy, setBusy] = useState(false);
  const { form, problems, show } = useProblems<"proof">();
  const { label, hint, missing, ...input } = PROOFS[method];

  // The dialog opened before its field was there.
  useEffect(() => (form.current?.elements.namedItem("proof") as HTMLElement | null)?.focus(), [form, method]);

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const field = event.currentTarget.elements.namedItem("proof") as HTMLInputElement;
    const code = method === "password" ? field.value : field.value.replaceAll(/\s/g, "");
    if (!code) return show({ proof: missing });
    setBusy(true);
    const result = await post("/api/v1/step-up", { method, code });
    if (result.ok) return onProved();
    setBusy(false);
    field.value = "";
    show({ proof: refusal(method, result.error) });
  }

  return (
    <form ref={form} onSubmit={submit} noValidate>
      <Field label={label} hint={hint} error={problems.proof}>
        {(wiring) => <input key={method} {...wiring} {...input} name="proof" autoCapitalize="none" spellCheck={false} maxLength={1024} className="field" />}
      </Field>
      {first === "totp" ? (
        <button
          type="button"
          className="mt-3 min-h-6 underline"
          onClick={() => {
            show({});
            setMethod(method === "totp" ? "recovery" : "totp");
          }}
        >
          {method === "totp" ? "Use a recovery code" : "Use the authenticator app"}
        </button>
      ) : null}
      <p className="mt-3 text-small text-quiet">Five wrong tries in a row end this session.</p>
      <div className="mt-5 flex flex-wrap justify-end gap-3">
        <Button onClick={onCancel}>Cancel</Button>
        <Button type="submit" look="primary" busy={busy}>
          {busy ? "Confirming…" : "Confirm"}
        </Button>
      </div>
    </form>
  );
}
