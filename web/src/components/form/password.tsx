"use client";
import { type ReactNode, useState } from "react";
import { Button } from "@/components/ui/button";
import { EyeIcon, EyeOffIcon } from "@/components/ui/icons";
import { Input } from "@/components/ui/input";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { PASSWORD_MIN, passwordAdvice, STRENGTH } from "@/lib/password";
import { Field } from "./field";

interface PasswordProps {
  label: string;
  name: string;
  error?: ReactNode;
  hint?: ReactNode;
  aside?: ReactNode;
  defaultValue?: string;
  large?: boolean;
}

/** Tells a password manager which account the password beside it belongs to. */
export const ForAccount = ({ name }: { name: string }) => <input type="text" name="username" autoComplete="username" value={name} readOnly tabIndex={-1} aria-hidden="true" className="sr-only" />;

export function CurrentPassword({ label, name, error, hint, aside, large }: PasswordProps) {
  return (
    <Field label={label} error={error} hint={hint} aside={aside}>
      {(wiring) => <Input large={large} {...wiring} name={name} type="password" autoComplete="current-password" />}
    </Field>
  );
}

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
          <span aria-hidden="true" className="mt-0.5 mb-2 grid grid-cols-4 gap-1">
            {[1, 2, 3, 4].map((step) => (
              <span key={step} className={`h-1 rounded-sm ${strength >= step ? "bg-foreground" : "bg-trace-dim"}`} />
            ))}
          </span>
          {text ? `${STRENGTH[strength]}. ${hint}` : `At least ${PASSWORD_MIN} characters. A password manager can make one and keep it.`}
        </>
      }
    >
      {(wiring) => (
        <InputGroup className="h-10 pr-1">
          <InputGroupInput {...wiring} name={name} type={shown ? "text" : "password"} defaultValue={defaultValue} onChange={(event) => setText(event.currentTarget.value)} autoComplete="new-password" autoCapitalize="none" spellCheck={false} />
          <Button variant="ghost" size="icon-sm" aria-pressed={shown} aria-label="Show what is typed" onClick={() => setShown(!shown)}>
            {shown ? <EyeOffIcon /> : <EyeIcon />}
          </Button>
        </InputGroup>
      )}
    </Field>
  );
}
