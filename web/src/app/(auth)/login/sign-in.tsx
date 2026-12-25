"use client";
import { type SubmitEvent, useRef, useState } from "react";
import { keepCsrf, post } from "@/api/browser";
import type { Fault } from "@/api/loaded";
import { returnCookie } from "@/lib/path";
import { Button, buttonLook } from "@/ui/button";
import { Field } from "@/ui/field";

function refusal(fault: Fault): string {
  if (fault.status === 401) return "That name and password do not match an account.";
  if (fault.status === 429) return "Too many attempts. Wait a few seconds, then try again.";
  if (fault.status === 403) return "The controller expects this page at another address. Open Sentinel at its public URL.";
  return fault.message;
}

export function SignIn({ next, github }: { next: string; github: boolean }) {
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
      ...(username ? null : { username: "Enter your user name." }),
      ...(password ? null : { password: "Enter your password." }),
    };
    setMissing(empty);
    setError(null);
    const first = Object.keys(empty)[0];
    if (first) return (form.current?.elements.namedItem(first) as HTMLInputElement | null)?.focus();
    setBusy(true);
    const result = await post<{ csrf: string }>("/api/v1/login", { username, password });
    if (result.ok) {
      try {
        keepCsrf(result.value.csrf);
      } catch {
        setBusy(false);
        return setError("Sentinel needs this browser's local storage to protect your changes. Allow it for this site, then sign in again.");
      }
      // A whole new document: nothing rendered for the signed-out reader may stay.
      return location.assign(next);
    }
    setBusy(false);
    setError(refusal(result.error));
  }

  return (
    <>
      <form ref={form} onSubmit={submit} noValidate className="space-y-4">
        <Field label="User name" error={missing.username}>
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
            document.cookie = returnCookie(next === "/" ? null : next, location.protocol === "https:");
          }}
        >
          Sign in with GitHub
        </a>
      ) : null}
    </>
  );
}
