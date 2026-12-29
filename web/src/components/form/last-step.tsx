"use client";
import { type ReactNode, useEffect, useState } from "react";
import { get } from "@/api/browser";
import type { Fault, Loaded } from "@/api/loaded";
import type { Security } from "@/api/types";
import { Load } from "@/components/page/load";
import { Button } from "@/components/ui/button";
import { DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { tooMany } from "@/lib/format";
import { BusyButton } from "./busy-button";
import { Field } from "./field";
import { FormProblem } from "./form-problem";
import { NeedsApp } from "./needs-app";
import { CurrentPassword, ForAccount } from "./password";
import { why } from "./use-change";
import { useForm } from "./use-form";

/** What the controller wants beside something that cannot be taken back. */
export interface Proof {
  confirm: string;
  password?: string;
  code?: string;
  method?: "recovery";
}

interface LastStepProps {
  title: string;
  /** Names once more what goes. */
  children: ReactNode;
  /** What has to be typed. */
  name: string;
  /** The words on the button that does it. */
  action: string;
  /** Resolves to null once it is done, or to why it was not. */
  onConfirm: (proof: Proof) => Promise<Fault | string | null>;
  onBack: () => void;
  onClose: () => void;
}

/** The second dialog before something final: the name typed in, and the proof of who asks. It is asked for each time. */
export function LastStep({ title, children, onClose, ...rest }: LastStepProps) {
  const [security, setSecurity] = useState<Loaded<Security> | null>(null);
  const read = () => void get<Security>("/api/v1/me/security").then(setSecurity);
  useEffect(read, []);
  if (security?.ok && !security.value.password && !security.value.mfa.enrolled) return <NeedsApp onClose={onClose} />;
  return (
    <>
      <DialogHeader>
        <DialogTitle>{title}</DialogTitle>
        <DialogDescription>{children}</DialogDescription>
      </DialogHeader>
      {security ? (
        <Load of={security} what="how you can confirm it" inside onRetry={read}>
          {({ password, mfa }) => <ProofForm {...rest} onClose={onClose} password={password} code={mfa.enrolled} />}
        </Load>
      ) : (
        <div role="status" className="flex flex-col gap-3">
          <span className="sr-only">Reading how you can confirm it</span>
          <Skeleton className="h-10" />
          <Skeleton className="h-10" />
        </div>
      )}
    </>
  );
}

function ProofForm({ name, action, password, code, onConfirm, onBack, onClose }: Omit<LastStepProps, "title" | "children"> & { password: boolean; code: boolean }) {
  const [recovery, setRecovery] = useState(false);
  const { form, busy, problems } = useForm(async (typed) => {
    const given = (typed.code ?? "").replace(/\s/g, "");
    if (typed.confirm?.trim() !== name) return { confirm: `Type ${name}, exactly like that.` };
    if (password && !typed.password) return { password: "Enter your password." };
    if (code && (recovery ? !given : !/^\d{6}$/.test(given))) return { code: recovery ? "Enter one of your recovery codes." : "Enter the six digits the app shows now." };
    const refused = await onConfirm({ confirm: name, password: password ? typed.password : undefined, code: code ? given : undefined, method: code && recovery ? "recovery" : undefined });
    if (refused === null) return onClose();
    if (typeof refused === "string") return { form: refused };
    if (refused.details?.reason === "wrong_password") return { password: "That password was not accepted." };
    if (refused.details?.reason === "wrong_code") return { code: recovery ? "That code was not accepted. Each recovery code works once." : "That code was not accepted. Wait for the next one, and check that your device's clock is right." };
    return { form: refused.status === 429 ? tooMany(refused) : why(refused) };
  });
  // The dialog opened before it knew what to ask for.
  useEffect(() => form.ref.current?.querySelector<HTMLInputElement>("[name=confirm]")?.focus(), [form.ref]);
  return (
    <form {...form} className="flex flex-col gap-4">
      <Field label={`Type ${name} to confirm`} error={problems.confirm}>
        {(wiring) => <Input {...wiring} name="confirm" autoComplete="off" autoCapitalize="none" spellCheck={false} />}
      </Field>
      {password ? (
        <>
          <ForAccount name="" />
          <CurrentPassword label="Your password" name="password" error={problems.password} />
        </>
      ) : null}
      {code ? (
        <Field
          key={recovery ? "recovery" : "totp"}
          label={recovery ? "Recovery code" : "Code from your authenticator app"}
          error={problems.code}
          hint="Five wrong tries end your session."
          aside={
            <button type="button" className="text-muted-foreground underline hover:text-foreground" onClick={() => setRecovery(!recovery)}>
              {recovery ? "Use the app" : "Use a recovery code"}
            </button>
          }
        >
          {(wiring) => <Input {...wiring} name="code" autoComplete={recovery ? "off" : "one-time-code"} inputMode={recovery ? undefined : "numeric"} autoCapitalize="none" spellCheck={false} className="font-mono" />}
        </Field>
      ) : null}
      <FormProblem>{problems.form}</FormProblem>
      <DialogFooter>
        <Button onClick={onBack}>Back</Button>
        <BusyButton type="submit" variant="danger" busy={busy}>
          {action}
        </BusyButton>
      </DialogFooter>
    </form>
  );
}
