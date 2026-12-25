"use client";
import { useEffect, useRef, useState } from "react";
import { explain, post } from "@/api/browser";
import type { GithubApp, GithubManifest } from "@/api/types";
import { tooMany } from "@/lib/format";
import { CREATE_REFUSAL, isGithubLogin } from "@/lib/github-app";
import { Button } from "@/ui/button";
import { Checkbox, Choices } from "@/ui/choices";
import { Field } from "@/ui/field";
import { FormProblem, useForm } from "@/ui/form";
import { withStepUp } from "@/ui/step-up";

export function CreateApp() {
  const [owner, setOwner] = useState<"organization" | "user">("organization");
  const [manifest, setManifest] = useState<GithubManifest | null>(null);
  const handover = useRef<HTMLFormElement>(null);
  const { form, busy, problems } = useForm(async ({ login = "", shared }) => {
    if (owner === "organization" && !isGithubLogin(login.trim())) return { login: "Enter the organization's name as it is in its GitHub address, such as my-org." };
    const result = await withStepUp(() =>
      post<GithubManifest>("/api/v1/github/app/manifest", { owner: owner === "user" ? { kind: owner } : { kind: owner, login: login.trim() }, public: Boolean(shared) }),
    );
    if (result.ok) return setManifest(result.value);
    const { error } = result;
    const why = CREATE_REFUSAL[error.details?.reason as NonNullable<GithubApp["create_refusal"]>];
    return { form: why ?? (error.status === 429 ? tooMany(error) : explain(error)) };
  });
  // GitHub takes the manifest from a form that the browser submits, not from a request of ours.
  useEffect(() => {
    if (manifest) handover.current?.submit();
  }, [manifest]);
  return (
    <>
      <form {...form} className="space-y-5">
        <Choices
          name="owner"
          legend="Who owns the App on GitHub?"
          value={owner}
          onChange={setOwner}
          options={[
            { value: "organization", label: "A GitHub organization", description: "You need to be one of its owners." },
            { value: "user", label: "Your own GitHub account", description: "The one you are signed in to on github.com." },
          ]}
        />
        {owner === "organization" ? (
          <Field label="Organization on GitHub" error={problems.login}>
            {(wiring) => <input {...wiring} name="login" autoComplete="off" autoCapitalize="none" spellCheck={false} className="field max-w-xs" />}
          </Field>
        ) : null}
        <Checkbox
          name="shared"
          label="Others may install it"
          description="Needed when more than one GitHub organization or account uses this deployment. Without it, only the owner can install the App."
        />
        <FormProblem>{problems.form}</FormProblem>
        <Button type="submit" look="primary" busy={busy || manifest !== null}>
          {busy || manifest ? "Going to GitHub…" : "Create on GitHub"}
        </Button>
      </form>
      {manifest ? (
        <form ref={handover} method="post" action={manifest.action_url} hidden>
          <input type="hidden" name="manifest" value={manifest.manifest} />
        </form>
      ) : null}
    </>
  );
}
