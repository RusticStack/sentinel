"use client";
import { type ReactNode, type SubmitEvent, useEffect, useRef, useState } from "react";
import { PASSWORD_MIN, passwordAdvice, STRENGTH } from "@/lib/password";
import { Field } from "./field";

/** What is wrong with a form, by the name of its control; `form` is for what no single control can put right. */
export type Problems = Record<string, ReactNode>;

/**
 * A form that keeps what was typed when it is refused and takes the person to the first control to change. `submit`
 * resolves to the problems it found, or to nothing when the work is done; it also gets the form, to empty it or to read a
 * control with several values.
 */
export function useForm(submit: (values: Record<string, string>, form: HTMLFormElement) => Promise<Problems | void> | Problems | void) {
  const element = useRef<HTMLFormElement>(null);
  const working = useRef(false);
  const [busy, setBusy] = useState(false);
  const [problems, setProblems] = useState<Problems>({});

  // After the render that shows the problem, so that focus arrives at a control whose description is already there.
  useEffect(() => {
    for (const control of element.current?.elements ?? []) {
      if (control instanceof HTMLElement && problems[(control as HTMLInputElement).name]) return control.focus();
    }
  }, [problems]);

  return {
    busy,
    problems,
    setProblems,
    form: {
      ref: element,
      noValidate: true,
      async onSubmit(event: SubmitEvent<HTMLFormElement>) {
        event.preventDefault();
        if (working.current) return;
        working.current = true;
        setBusy(true);
        const target = event.currentTarget;
        const found = await submit(Object.fromEntries(new FormData(target)) as Record<string, string>, target);
        working.current = false;
        setBusy(false);
        setProblems(found ?? {});
      },
    },
  };
}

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
