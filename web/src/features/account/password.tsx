"use client";
import { post } from "@/api/browser";
import { BusyButton } from "@/components/form/busy-button";
import { FormProblem } from "@/components/form/form-problem";
import { CurrentPassword, ForAccount, NewPassword } from "@/components/form/password";
import { withStepUp } from "@/components/form/step-up";
import { why } from "@/components/form/use-change";
import { useForm } from "@/components/form/use-form";
import { Button } from "@/components/ui/button";
import { tooMany } from "@/lib/format";
import { passwordProblem } from "@/lib/password";
import { FORM, Standing } from "./setting";
import { useUnfold } from "./use-unfold";

export function ChangePassword({ account, asksForCode }: { account: string; asksForCode: boolean }) {
  const { open, place, turn } = useUnfold();
  const { form, busy, problems, setProblems } = useForm(async ({ current = "", fresh = "" }) => {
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
    return { form: error.status === 429 ? tooMany(error) : why(error) };
  });
  return (
    <div ref={place}>
      {open ? (
        <form {...form} aria-label="Change password" className={FORM}>
          <ForAccount name={account} />
          <CurrentPassword label="Current password" name="current" error={problems.current} />
          <NewPassword label="New password" name="fresh" error={problems.fresh} context={[account]} />
          <FormProblem>{problems.form}</FormProblem>
          <p className="text-xs text-muted-foreground">
            This signs you out everywhere: every browser, this one too, and every app below.
            {asksForCode ? " You confirm it with your authenticator app." : ""}
          </p>
          <div className="flex flex-wrap gap-2">
            <BusyButton type="submit" variant="primary" busy={busy}>
              {busy ? "Changing…" : "Change password"}
            </BusyButton>
            <Button
              onClick={() => {
                setProblems({});
                turn(false);
              }}
            >
              Cancel
            </Button>
          </div>
        </form>
      ) : (
        <Standing
          action={
            <Button size="sm" onClick={() => turn(true)}>
              Change password
            </Button>
          }
        >
          <span className="text-muted-foreground">Changing it signs you out everywhere: every browser, this one too, and every app below.</span>
        </Standing>
      )}
    </div>
  );
}
