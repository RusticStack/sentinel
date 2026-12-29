"use client";
import { useEffect, useRef, useState } from "react";
import { explain, post } from "@/api/browser";
import type { GithubApp, GithubManifest, Tenant } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { Choices } from "@/components/form/choices";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { withStepUp } from "@/components/form/step-up";
import { useForm } from "@/components/form/use-form";
import { useAccessChange } from "@/features/organization/reason";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { tooMany } from "@/lib/format";
import { CREATE_REFUSAL, githubLogin, isGithubLogin } from "@/lib/github-app";
import { leavesFor } from "./way-back";

/** For one organization, or without one for the App that organizations share. */
export function CreateApp({ organization }: { organization?: { slug: string; kind: Tenant["kind"] } }) {
  // Nobody else could install the private App of a person, so an organization's belongs to an organization.
  const personal = organization?.kind !== "organization";
  const [owner, setOwner] = useState(organization?.kind === "personal" ? "user" : "organization");
  const { send } = useAccessChange();
  const [manifest, setManifest] = useState<GithubManifest | null>(null);
  const handover = useRef<HTMLFormElement>(null);
  const { form, busy, problems } = useForm(async ({ login: typed = "", shared, writes }) => {
    const login = githubLogin(typed);
    if (owner === "organization" && !isGithubLogin(login)) return { login: "Enter the organization's name as it is in its GitHub address, such as my-org." };
    const by = owner === "user" ? { kind: "user" } : { kind: "organization", login };
    const result = organization
      ? await send<GithubManifest>("create", `/api/v1/tenants/${encodeURIComponent(organization.slug)}/github/app/manifest`, { method: "POST", body: { owner: by, public: Boolean(shared), jobs_write: Boolean(writes) } })
      : await withStepUp(() => post<GithubManifest>("/api/v1/github/app/manifest", { owner: by, jobs_write: Boolean(writes) }));
    if (result.ok) {
      leavesFor(organization?.slug ?? null);
      return setManifest(result.value);
    }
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
        {personal ? (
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
        ) : null}
        {owner === "organization" ? (
          <Field label="Organization on GitHub" hint="Its name as in github.com/NAME. You have to be one of its owners there." error={problems.login}>
            {(wiring) => <Input large {...wiring} name="login" autoComplete="off" autoCapitalize="none" spellCheck={false} className="max-w-80" />}
          </Field>
        ) : null}
        {organization ? (
          <label className="flex cursor-pointer items-start gap-2.5">
            <Checkbox name="shared" className="mt-0.5" />
            <span className="min-w-0">
              <span className="block font-medium">Other GitHub accounts may install it</span>
              <span className="block text-xs text-muted-foreground">Needed when the repositories of {organization.slug} are spread over several accounts. Without it, only the owner can install the App.</span>
            </span>
          </label>
        ) : null}
        <label className="flex cursor-pointer items-start gap-2.5">
          <Checkbox name="writes" className="mt-0.5" />
          <span className="min-w-0">
            <span className="block font-medium">Jobs may publish to GitHub</span>
            <span className="block text-xs text-muted-foreground">Lets the App write releases, tags, packages, issues and comments. A job gets that only if its pipeline declares it, on the branches and tags an administrator allows.</span>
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
