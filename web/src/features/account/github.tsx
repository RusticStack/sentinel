"use client";
import { useState } from "react";
import { post } from "@/api/browser";
import { BusyButton } from "@/components/form/busy-button";
import { FormProblem } from "@/components/form/form-problem";
import { withStepUp } from "@/components/form/step-up";
import { why } from "@/components/form/use-change";
import { useForm } from "@/components/form/use-form";
import { Ago } from "@/components/time/elapsed";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { tooMany } from "@/lib/format";
import { isGithubUrl } from "@/lib/github-app";
import { returnCookie } from "@/lib/path";
import { Standing } from "./setting";

/** `returned`: the person comes back from GitHub. What the controller lists says whether it worked. */
export function GithubLink({ linked, returned }: { linked: number | null; returned: boolean }) {
  const [leaving, setLeaving] = useState(false);
  const { form, busy, problems } = useForm(async () => {
    const result = await withStepUp(() => post<{ authorize_url: string }>("/api/v1/identities/github/link"));
    if (!result.ok) return { form: result.error.status === 429 ? tooMany(result.error) : why(result.error) };
    if (!isGithubUrl(result.value.authorize_url)) return { form: "The controller gave an address that is not GitHub's." };
    setLeaving(true);
    document.cookie = returnCookie("/account?github=linked", location.protocol === "https:");
    location.assign(result.value.authorize_url);
  });
  if (linked !== null) {
    return (
      <>
        {returned ? (
          <Alert variant="pass" role="status">
            Your GitHub account is linked. You can sign in with it now.
          </Alert>
        ) : null}
        <Standing>
          Linked <Ago ms={linked} />. <span className="text-muted-foreground">An administrator of the platform can unlink it on the controller's machine with </span>
          <code className="font-mono text-xs">sentinel admin identity unlink</code>.
        </Standing>
      </>
    );
  }
  return (
    <form {...form} className="flex flex-col gap-3">
      {returned ? (
        <Alert variant="warn" role="status">
          <AlertTitle>Your GitHub account was not linked</AlertTitle>
          <AlertDescription>You may have canceled on GitHub, taken more than ten minutes, or used a GitHub account that cannot be linked here.</AlertDescription>
        </Alert>
      ) : null}
      <Standing
        action={
          <BusyButton type="submit" size="sm" busy={busy || leaving}>
            {busy || leaving ? "Going to GitHub…" : "Link a GitHub account"}
          </BusyButton>
        }
      >
        <span className="text-muted-foreground">Not linked. You confirm that it is you, approve on GitHub and come back here.</span>
      </Standing>
      <FormProblem>{problems.form}</FormProblem>
    </form>
  );
}
