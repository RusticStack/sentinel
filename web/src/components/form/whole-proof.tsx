"use client";
import { type ReactNode, useEffect, useState } from "react";
import { get } from "@/api/browser";
import type { Fault, Loaded } from "@/api/loaded";
import type { Security } from "@/api/types";
import { Load } from "@/components/page/load";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { tooMany } from "@/lib/format";
import { Field } from "./field";
import { NeedsApp } from "./needs-app";
import { CurrentPassword, ForAccount } from "./password";
import type { Problems } from "./use-form";

/** What the account has to give: its password, a code of its second factor, or both. */
interface Needs {
  password: boolean;
  code: boolean;
}

type Typed = Partial<Record<string, string>>;

/** Asks how this account can prove itself, and then shows the form that wants the proof. `children` stands above it. */
export function WithProof({ onClose, form, children }: { onClose: () => void; form: (needs: Needs) => ReactNode; children: ReactNode }) {
  const [security, setSecurity] = useState<Loaded<Security> | null>(null);
  const read = () => void get<Security>("/api/v1/me/security").then(setSecurity);
  useEffect(read, []);
  if (security?.ok && !security.value.password && !security.value.mfa.enrolled) return <NeedsApp onClose={onClose} />;
  return (
    <>
      {children}
      {security ? (
        <Load of={security} what="how you can confirm it" inside onRetry={read}>
          {({ password, mfa }) => form({ password, code: mfa.enrolled })}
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

/** The proof that goes with one request. It is asked for each time, also when one was given a minute ago. */
export function useWholeProof({ password, code }: Needs) {
  const [recovery, setRecovery] = useState(false);
  const codeOf = (typed: Typed) => (typed.code ?? "").replace(/\s/g, "");
  return {
    missing(typed: Typed): Record<string, string> | null {
      const given = codeOf(typed);
      if (password && !typed.password) return { password: "Enter your password." };
      if (code && (recovery ? !given : !/^\d{6}$/.test(given))) return { code: recovery ? "Enter one of your recovery codes." : "Enter the six digits the app shows now." };
      return null;
    },
    body: (typed: Typed) => ({ password: password ? typed.password : undefined, code: code ? codeOf(typed) : undefined, method: code && recovery ? "recovery" : undefined }),
    refused(fault: Fault): Record<string, string> | null {
      if (fault.details?.reason === "wrong_password") return { password: "That password was not accepted." };
      if (fault.details?.reason === "wrong_code") return { code: recovery ? "That code was not accepted. Each recovery code works once." : "That code was not accepted. Wait for the next one, and check that your device's clock is right." };
      return fault.status === 429 ? { form: tooMany(fault) } : null;
    },
    fields: (problems: Problems) => (
      <>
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
      </>
    ),
  };
}
