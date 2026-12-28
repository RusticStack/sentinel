"use client";
import { explain, postPublic } from "@/api/browser";
import type { Accepted, Delivery } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { NewPassword } from "@/components/form/password";
import { useForm } from "@/components/form/use-form";
import { Input } from "@/components/ui/input";
import { emailProblem } from "@/lib/fields";
import { tooMany } from "@/lib/format";
import { passwordProblem } from "@/lib/password";

export interface SignedUp {
  email: string;
  by: Delivery;
}

const REFUSED: Record<string, string> = {
  registration_closed: "This deployment takes no new accounts. If you already have one, sign in.",
  invitation_required: "You need an invitation to create an account here. Ask an administrator to invite your address, then open the link in the invitation.",
  invitation_unusable: "This invitation cannot be used any more, or it was sent to another address. Ask whoever invited you for a new one.",
};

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
    <form {...form} className="flex flex-col gap-4">
      <Field label="Email address" error={problems.email}>
        {(wiring) => <Input large {...wiring} name="email" type="email" autoComplete="email" autoCapitalize="none" spellCheck={false} />}
      </Field>
      <Field label="Your name" hint="Optional. Others in your organizations see it.">
        {(wiring) => <Input large {...wiring} name="display_name" autoComplete="name" maxLength={128} />}
      </Field>
      <NewPassword label="Password" name="password" error={problems.password} />
      <FormProblem>{problems.form}</FormProblem>
      <BusyButton type="submit" variant="primary" size="lg" busy={busy} className="mt-1 w-full">
        {busy ? "Creating the account…" : "Create account"}
      </BusyButton>
    </form>
  );
}
