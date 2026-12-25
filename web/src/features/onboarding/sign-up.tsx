"use client";
import { explain, postPublic } from "@/api/browser";
import type { Accepted, Delivery } from "@/api/types";
import { emailProblem } from "@/lib/fields";
import { tooMany } from "@/lib/format";
import { passwordProblem } from "@/lib/password";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { FormProblem, NewPassword, useForm } from "@/ui/form";

export interface SignedUp {
  email: string;
  by: Delivery;
}

const REFUSED: Record<string, string> = {
  registration_closed: "This deployment takes no new accounts. If you already have one, sign in.",
  invitation_required: "You need an invitation to create an account here. Ask an administrator to invite your address, then open the link in the invitation.",
  invitation_unusable: "This invitation cannot be used any more, or it was sent to another address. Ask whoever invited you for a new one.",};

export function SignUp({ invitation, onDone }: { invitation?: string; onDone: (result: SignedUp) => void }) {
  const { form, busy, problems } = useForm(async ({ email = "", display_name = "", password = "" }) => {
    const found = { email: emailProblem(email), password: passwordProblem(password) };
    if (found.email || found.password) return found;
    const result = await postPublic<Accepted>("/api/v1/register", {
      email: email.trim(),
      password,
      ...(display_name.trim() ? { display_name: display_name.trim() } : null),
      ...(invitation ? { invitation } : null),
    });
    if (result.ok) return onDone({ email: email.trim(), by: result.value.verification });
    const { error } = result;
    if (error.status === 429) return { form: tooMany(error) };
    if (error.code === "invalid_request") return { email: "The controller does not accept this address. Check it for typing mistakes." };
    return { form: REFUSED[error.details?.reason ?? ""] ?? explain(error) };
  });
  return (
    <form {...form} className="space-y-4">
      <Field label="Email address" error={problems.email}>
        {(wiring) => <input {...wiring} name="email" type="email" autoComplete="email" autoCapitalize="none" spellCheck={false} className="field" />}
      </Field>
      <Field label="Your name" hint="Optional. Others in your organizations see it.">
        {(wiring) => <input {...wiring} name="display_name" autoComplete="name" maxLength={128} className="field" />}
      </Field>
      <NewPassword label="Password" name="password" error={problems.password} />
      <FormProblem>{problems.form}</FormProblem>
      <Button type="submit" look="primary" busy={busy} className="w-full">
        {busy ? "Creating the account…" : "Create account"}
      </Button>
    </form>
  );
}
