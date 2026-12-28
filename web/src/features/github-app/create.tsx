"use client";
import { useEffect, useRef, useState } from "react";
import { explain, post } from "@/api/browser";
import type { GithubApp, GithubManifest } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { Choices } from "@/components/form/choices";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { withStepUp } from "@/components/form/step-up";
import { useForm } from "@/components/form/use-form";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { tooMany } from "@/lib/format";
import { CREATE_REFUSAL, isGithubLogin } from "@/lib/github-app";

export function CreateApp() {
  const [owner, setOwner] = useState("organization");
  const [manifest, setManifest] = useState<GithubManifest | null>(null);
  const handover = useRef<HTMLFormElement>(null);
  const { form, busy, problems } = useForm(async ({ login = "", shared }) => {
    if (owner === "organization" && !isGithubLogin(login.trim())) return { login: "Enter the organization's name as it is in its GitHub address, such as my-org." };
    const result = await withStepUp(() =>
      post<GithubManifest>("/api/v1/github/app/manifest", { owner: owner === "user" ? { kind: "user" } : { kind: "organization", login: login.trim() }, public: Boolean(shared) }),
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
      <form {...form} className="flex flex-col gap-5">
        <Choices
          name="owner"
          legend="Who owns the App on GitHub?"
          chosen={owner}
          onChoose={setOwner}
          options={[
            { value: "organization", label: "A GitHub organization", hint: "You need to be one of its owners." },
            { value: "user", label: "Your own GitHub account", hint: "The one you are signed in to on github.com." },
          ]}
        />
        {owner === "organization" ? (
          <Field label="Organization on GitHub" error={problems.login}>
            {(wiring) => <Input large {...wiring} name="login" autoComplete="off" autoCapitalize="none" spellCheck={false} className="max-w-80" />}
          </Field>
        ) : null}
        <label className="flex cursor-pointer items-start gap-2.5">
          <Checkbox name="shared" className="mt-0.5" />
          <span className="min-w-0">
            <span className="block font-medium">Others may install it</span>
            <span className="block text-xs text-muted-foreground">Needed when more than one GitHub organization or account uses this deployment. Without it, only the owner can install the App.</span>
          </span>
        </label>
        <FormProblem>{problems.form}</FormProblem>
        <BusyButton type="submit" variant="primary" size="lg" busy={busy || manifest !== null} className="self-start">
          {busy || manifest ? "Going to GitHub…" : "Create on GitHub"}
        </BusyButton>
      </form>
      {manifest ? (
        <form ref={handover} method="post" action={manifest.action_url} hidden>
          <input type="hidden" name="manifest" value={manifest.manifest} />
        </form>
      ) : null}
    </>
  );
}
