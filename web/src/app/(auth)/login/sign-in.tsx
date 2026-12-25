"use client";
import { type SubmitEvent, useRef, useState } from "react";
import { explain, signIn } from "@/api/browser";
import type { Fault } from "@/api/loaded";
import { tooMany } from "@/lib/format";
import { returnCookie } from "@/lib/path";
import { Button, buttonLook } from "@/ui/button";
import { Field } from "@/ui/field";

function refusal(fault: Fault): string {
  if (fault.status === 401) return "That name and password do not match an account. An email address works once it is confirmed.";
  if (fault.status === 429) return tooMany(fault);
  return explain(fault);
}

export function SignIn({ next, github, onLeave }: { next: string; github: boolean; /** Called just before the browser leaves the page. */ onLeave?: () => void }) {
  const [busy, setBusy] = useState(false);
  const [missing, setMissing] = useState<{ username?: string; password?: string }>({});
  const [error, setError] = useState<string | null>(null);
  const form = useRef<HTMLFormElement>(null);

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    if (busy) return;
    const data = new FormData(event.currentTarget);
    const username = String(data.get("username")).trim();
    const password = String(data.get("password"));
    const empty = {
      ...(username ? null : { username: "Enter your user name or email address." }),
      ...(password ? null : { password: "Enter your password." }),
    };
    setMissing(empty);
    setError(null);
    const first = Object.keys(empty)[0];
    if (first) return (form.current?.elements.namedItem(first) as HTMLInputElement | null)?.focus();
    setBusy(true);
    const result = await signIn(username, password);
    // A whole new document: nothing rendered for the signed-out reader may stay.
    if (result.ok) {
      onLeave?.();
      return location.assign(next);
    }
    setBusy(false);
    setError(refusal(result.error));
  }

  return (
    <>
      <form ref={form} onSubmit={submit} noValidate className="space-y-4">
        <Field label="User name or email address" error={missing.username}>
          {(wiring) => <input {...wiring} name="username" autoComplete="username" autoCapitalize="none" spellCheck={false} className="field" />}
        </Field>
        <Field label="Password" error={missing.password}>
          {(wiring) => <input {...wiring} name="password" type="password" autoComplete="current-password" className="field" />}
        </Field>
        <p role="alert" className="text-fail empty:hidden">
          {error}
        </p>
        <Button type="submit" look="primary" busy={busy} className="w-full">
          {busy ? "Signing in…" : "Sign in"}
        </Button>
      </form>
      {github ? (
        <a
          href="/auth/github/start"
          className={buttonLook("plain", "mt-3 w-full")}
          onClick={() => {
            onLeave?.();
            document.cookie = returnCookie(next, location.protocol === "https:");
          }}
        >
          Sign in with GitHub
        </a>
      ) : null}
    </>
  );
}
