"use client";
import { type SubmitEvent, useRef, useState } from "react";
import { explain, signIn } from "@/api/browser";
import type { Fault } from "@/api/loaded";
import { BusyButton } from "@/components/form/busy-button";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { remember } from "@/components/shell/cookies";
import { buttonVariants } from "@/components/ui/button";
import { GitHubMark } from "@/components/ui/github-mark";
import { Input } from "@/components/ui/input";
import { Link } from "@/components/ui/link";
import { tooMany } from "@/lib/format";
import { returnCookie } from "@/lib/path";
import { type GithubWay, TRIED_COOKIE, WAY_COOKIE, wayAt } from "@/lib/sign-in-way";

function refusal(fault: Fault): string {
  if (fault.status === 401) return "That name and password do not match an account. An email address works once it is confirmed.";
  if (fault.status === 429) return tooMany(fault);
  return explain(fault);
}

export function SignIn({ next, github, onLeave }: { next: string; /** Where signing in with GitHub starts. */ github: GithubWay[]; /** Called just before the browser leaves the page. */ onLeave?: () => void }) {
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
      remember(WAY_COOKIE, "password");
      remember(TRIED_COOKIE, "");
      return location.assign(next);
    }
    setBusy(false);
    setError(refusal(result.error));
  }

  return (
    <>
      <form ref={form} onSubmit={submit} noValidate className="flex flex-col gap-4">
        <Field label="User name or email address" error={missing.username}>
          {(wiring) => <Input large {...wiring} name="username" autoComplete="username" autoCapitalize="none" spellCheck={false} />}
        </Field>
        <Field
          label="Password"
          error={missing.password}
          aside={
            <Link href="/forgot-password" className="text-muted-foreground transition-colors hover:text-foreground hover:underline">
              Forgot your password?
            </Link>
          }
        >
          {(wiring) => <Input large {...wiring} name="password" type="password" autoComplete="current-password" />}
        </Field>
        <FormProblem>{error}</FormProblem>
        <BusyButton type="submit" variant="primary" size="lg" busy={busy} className="mt-1 w-full">
          {busy ? "Signing in…" : "Sign in"}
        </BusyButton>
      </form>
      {github.map(({ href, last }) => (
        <a
          key={href}
          href={href}
          className={buttonVariants({ size: "lg", className: "mt-2.5 w-full" })}
          onClick={() => {
            onLeave?.();
            document.cookie = returnCookie(next, location.protocol === "https:");
            remember(TRIED_COOKIE, wayAt(href), 600);
          }}
        >
          <GitHubMark />
          {last ? "Sign in with GitHub, as last time" : "Sign in with GitHub"}
        </a>
      ))}
    </>
  );
}
