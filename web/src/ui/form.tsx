"use client";
import { type ReactNode, useState } from "react";
import { PASSWORD_MIN, passwordAdvice, STRENGTH } from "@/lib/password";
import { Field } from "./field";

export { type Problems, useForm } from "@/components/form/use-form";

/** The place for a problem of the whole form. It is always there, because only a change inside it is announced. */
export function FormProblem({ children }: { children: ReactNode }) {
  return (
    <div role="alert" className="text-fail empty:hidden">
      {children}
    </div>
  );
}

interface PasswordProps {
  label: string;
  name: string;
  error?: ReactNode;
  hint?: ReactNode;
  defaultValue?: string;
}

/** Tells a password manager which account the password beside it belongs to. */
export const ForAccount = ({ name }: { name: string }) => (
  <input type="text" name="username" autoComplete="username" value={name} readOnly tabIndex={-1} aria-hidden="true" className="sr-only" />
);

export function CurrentPassword({ label, name, error, hint }: PasswordProps) {
  return (
    <Field label={label} error={error} hint={hint}>
      {(wiring) => <input {...wiring} name={name} type="password" autoComplete="current-password" className="field" />}
    </Field>
  );
}

const METER = ["bg-raised", "bg-fail", "bg-warn", "bg-pass", "bg-pass"] as const;

/** A new password, typed once: it can be looked at instead of repeated. */
export function NewPassword({ label, name, error, defaultValue = "", context }: PasswordProps & { context?: string[] }) {
  const [text, setText] = useState(defaultValue);
  const [shown, setShown] = useState(false);
  const { strength, hint } = passwordAdvice(text, context);
  return (
    <Field
      label={label}
      error={error}
      hint={
        <>
          <span aria-hidden="true" className="mt-2 mb-1.5 grid grid-cols-4 gap-1">
            {[1, 2, 3, 4].map((step) => (
              <span key={step} className={`h-1 rounded-control ${strength >= step ? METER[strength] : "bg-raised"}`} />
            ))}
          </span>
          {text ? `${STRENGTH[strength]}. ${hint}` : `At least ${PASSWORD_MIN} characters. A password manager can make one and keep it.`}
        </>
      }
    >
      {(wiring) => (
        <span className="flex gap-2">
          <input
            {...wiring}
            name={name}
            type={shown ? "text" : "password"}
            defaultValue={defaultValue}
            onChange={(event) => setText(event.currentTarget.value)}
            autoComplete="new-password"
            autoCapitalize="none"
            spellCheck={false}
            className="field"
          />
          <button type="button" className="control hover:bg-surface" aria-pressed={shown} onClick={() => setShown(!shown)}>
            Show<span className="sr-only"> the password</span>
          </button>
        </span>
      )}
    </Field>
  );
}
