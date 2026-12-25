"use client";
import { useState } from "react";
import { explain, post } from "@/api/browser";
import { tooMany } from "@/lib/format";
import { isGithubUrl } from "@/lib/github-app";
import { returnCookie } from "@/lib/path";
import { Button } from "@/ui/button";
import { Callout } from "@/ui/callout";
import { FormProblem, useForm } from "@/ui/form";
import { withStepUp } from "@/ui/step-up";
import { Ago } from "@/ui/time";

/** `returned`: the person comes back from GitHub. What the controller lists says whether it worked. */
export function GithubLink({ linked, offered, returned }: { linked: number | null; offered: boolean; returned: boolean }) {
  const [leaving, setLeaving] = useState(false);
  const { form, busy, problems } = useForm(async () => {
    const result = await withStepUp(() => post<{ authorize_url: string }>("/api/v1/identities/github/link"));
    if (!result.ok) return { form: result.error.status === 429 ? tooMany(result.error) : explain(result.error) };
    if (!isGithubUrl(result.value.authorize_url)) return { form: "The controller gave an address that is not GitHub's." };
    setLeaving(true);
    document.cookie = returnCookie("/account?github=linked", location.protocol === "https:");
    location.assign(result.value.authorize_url);
  });
  if (linked !== null) {
    return (
      <>
        {returned ? (
          <Callout tone="pass" role="status">
            <p>Your GitHub account is linked. You can sign in with it now.</p>
          </Callout>
        ) : null}
        <p>
          Linked <Ago ms={linked} />.
        </p>
        <p className="text-small text-quiet">
          An operator can unlink it on the controller's host with <code className="font-mono">sentinel admin identity unlink</code>.
        </p>
      </>
    );
  }
  if (!offered) return <p>This deployment does not offer GitHub sign-in.</p>;
  return (
    <form {...form} className="space-y-4">
      {returned ? (
        <Callout tone="warn" role="status" title="Your GitHub account was not linked">
          <p>You may have canceled on GitHub, taken more than ten minutes, or used a GitHub account that already belongs to another Sentinel account.</p>
        </Callout>
      ) : null}
      <p>No GitHub account is linked. You confirm that it is you, approve on GitHub and come back here.</p>
      <FormProblem>{problems.form}</FormProblem>
      <Button type="submit" busy={busy || leaving}>
        {busy || leaving ? "Going to GitHub…" : "Link a GitHub account"}
      </Button>
    </form>
  );
}
