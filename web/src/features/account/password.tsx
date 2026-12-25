"use client";
import { explain, post } from "@/api/browser";
import { tooMany } from "@/lib/format";
import { passwordProblem } from "@/lib/password";
import { Button } from "@/ui/button";
import { CurrentPassword, ForAccount, FormProblem, NewPassword, useForm } from "@/ui/form";
import { withStepUp } from "@/ui/step-up";

export function ChangePassword({ account, asksForCode }: { account: string; asksForCode: boolean }) {
  const { form, busy, problems } = useForm(async ({ current = "", fresh = "" }) => {
    const found = {
      current: current ? null : "Enter your current password.",
      fresh: passwordProblem(fresh) ?? (fresh === current ? "This is your current password." : null),
    };
    if (found.current || found.fresh) return found;
    const result = await withStepUp(() => post("/api/v1/password", { current, new: fresh }));
    // The session ended with the change, so the page has nothing more to show.
    if (result.ok) return location.assign("/login?reason=password-changed");
    const { error } = result;
    if (error.details?.reason === "wrong_password") return { current: "That is not your current password. Five wrong tries end your session." };
    return { form: error.status === 429 ? tooMany(error) : explain(error) };
  });
  return (
    <form {...form} className="space-y-4">
      <ForAccount name={account} />
      <CurrentPassword label="Current password" name="current" error={problems.current} />
      <NewPassword label="New password" name="fresh" error={problems.fresh} context={[account]} />
      <FormProblem>{problems.form}</FormProblem>
      <p className="text-small text-quiet">
        This signs you out everywhere: every session of yours, this one too, and every app below.
        {asksForCode ? " You confirm it with your authenticator app." : ""}
      </p>
      <Button type="submit" busy={busy}>
        {busy ? "Changing…" : "Change password"}
      </Button>
    </form>
  );
}
