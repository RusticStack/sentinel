"use client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import type { Member } from "@/api/administration";
import { repositoryHref } from "@/lib/places";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { type Problems, useForm } from "@/ui/form";
import { Choices, Form } from "@/ui/form-parts";
import { useChange, why } from "@/ui/use-change";
import { memberName } from "./members";
import { useAccessChange } from "./reason";

export function CreateRepository({ slug }: { slug: string }) {
  const router = useRouter();
  const { busy, send } = useChange();
  const { form, problems } = useForm(submit);

  async function submit(values: Record<string, string>): Promise<Problems | void> {
    const name = (values.name ?? "").trim();
    if (!/^[A-Za-z0-9._-]{1,128}$/.test(name)) return { name: name ? "Use up to 128 letters, digits, dots, dashes and underscores." : "Enter a name." };
    const result = await send("create", `/api/v1/tenants/${encodeURIComponent(slug)}/repos`, { body: { name } }, `${name} is created.`);
    if (result.ok) return router.push(repositoryHref(slug, name));
    return result.error.status === 409 ? { name: "There is a repository with this name already." } : { form: why(result.error) };
  }

  return (
    <Form {...form} label="Add a repository" error={problems.form}>
      <Field label="Name" error={problems.name} className="max-w-sm">
        {(wiring) => <input {...wiring} name="name" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={128} className="field" />}
      </Field>
      <Button type="submit" busy={busy === "create"}>
        {busy === "create" ? "Creating…" : "Add repository"}
      </Button>
    </Form>
  );
}

const ACCESS = {
  none: { label: "None", hint: "Takes away what they have here.", access: [] },
  read: { label: "Read", hint: "Sees runs, logs and artifacts.", access: ["read"] },
  run: { label: "Read and run", hint: "Can also start, cancel and repeat runs. For a reader this has no effect until they become an operator.", access: ["read", "run"] },
} as const;

/**
 * The controller does not tell what a member may do in a repository now, so nothing is chosen beforehand: a form that
 * opened on "read" would quietly take the rest away from somebody who has more.
 */
export function GiveAccess({ slug, repository, members, complete }: { slug: string; repository: string; members: Member[]; complete: boolean }) {
  const { busy, send } = useAccessChange();
  const { form, problems } = useForm(submit);
  const [chosen, setChosen] = useState("");
  const [secrets, setSecrets] = useState(false);
  const [user, setUser] = useState("");
  const member = members.find((each) => each.user === user);

  async function submit(): Promise<Problems | void> {
    const wrong: Problems = {
      ...(member ? null : { member: "Choose somebody." }),
      ...(chosen ? null : { access: "Choose what they may do." }),
    };
    if (!member || !chosen) return wrong;
    const access = [...ACCESS[chosen as keyof typeof ACCESS].access, ...(secrets && member.kind === "person" ? ["secrets"] : [])];
    const tenant = `/api/v1/tenants/${encodeURIComponent(slug)}`;
    const path =
      member.kind === "service"
        ? `${tenant}/service-accounts/${member.user}/repos/${encodeURIComponent(repository)}`
        : `${tenant}/repos/${encodeURIComponent(repository)}/grants/${member.user}`;
    const result = await send("access", path, { method: "PUT", body: { access } }, access.length ? `${memberName(member)} has the new access.` : `${memberName(member)} has no access to ${repository} any more.`);
    if (!result.ok) return { form: why(result.error) };
    setChosen("");
    setSecrets(false);
    setUser("");
  }

  return (
    <Form {...form} label={`Access to ${repository}`} error={problems.form}>
      <Field label="Member" hint={complete ? undefined : "Only the first 1,000 members are listed."} error={problems.member} className="max-w-sm">
        {(wiring) => (
          <select {...wiring} name="member" value={user} onChange={(event) => setUser(event.target.value)} className="field">
            <option value="" disabled>
              Choose one
            </option>
            {members.map((each) => (
              <option key={each.user} value={each.user}>
                {memberName(each)}
                {each.kind === "service" ? " (service account)" : ""}
              </option>
            ))}
          </select>
        )}
      </Field>
      <Choices
        legend="Access from now on"
        name="access"
        options={Object.entries(ACCESS).map(([value, { label, hint }]) => ({ value, label, hint }))}
        chosen={chosen}
        onChoose={setChosen}
        error={problems.access}
      />
      {member?.kind === "service" ? null : (
        <label className="flex min-h-8 items-start gap-2 py-1">
          <input type="checkbox" checked={secrets} onChange={(event) => setSecrets(event.target.checked)} className="mt-1 size-4 shrink-0 accent-ink" />
          <span>
            May also set the repository's secrets
            <span className="block text-small text-quiet">Nobody can read a secret back, with this or without.</span>
          </span>
        </label>
      )}
      <p className="max-w-prose text-small text-quiet">This replaces the access they have here. Sentinel cannot show yet what that is.</p>
      <Button type="submit" busy={busy === "access"}>
        {busy === "access" ? "Saving…" : "Replace access"}
      </Button>
    </Form>
  );
}
