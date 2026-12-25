"use client";
import { useRouter } from "next/navigation";
import type { SubmitEvent } from "react";
import { organizationHref } from "@/lib/places";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { useProblems } from "@/ui/problems";
import { Form } from "@/ui/form-parts";
import { useChange, why } from "@/ui/use-change";
import { slugProblem } from "./slug";

/** `platform`: created by an administrator of the platform for somebody else, so it starts without members. */
export function CreateOrganization({ platform = false }: { platform?: boolean }) {
  const router = useRouter();
  const { busy, send } = useChange();
  const { form, problems, show } = useProblems<"slug">();

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const slug = String(new FormData(event.currentTarget).get("slug")).trim();
    const wrong = slugProblem(slug);
    if (!show(wrong ? { slug: wrong } : {})) return;
    const result = await send("create", platform ? "/api/v1/admin/tenants" : "/api/v1/orgs", { body: { slug } }, `${slug} is created.`);
    if (result.ok) return router.push(organizationHref(slug, platform ? "members" : ""));
    const { error } = result;
    if (error.status === 409) show({ slug: "This name is taken." });
    else if (error.status === 400) show({ slug: "This name is reserved or not allowed." });
    else if (error.status === 403 && error.code !== "declined") show({ form: "You may not create organizations here. Ask a platform administrator to create one for you." });
    else if (error.code === "quota_exceeded") show({ form: "You have created as many organizations as you may for now: 3 in an hour, 10 in all." });
    else show({ form: why(error) });
  }

  return (
    <Form ref={form} label="Create an organization" onSubmit={submit} error={problems.form}>
      <Field label="Name" hint="2 to 63 lowercase letters, digits and hyphens. It is part of addresses and cannot be changed." error={problems.slug} className="max-w-sm">
        {(wiring) => <input {...wiring} name="slug" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={63} className="field" />}
      </Field>
      <Button type="submit" busy={busy === "create"}>
        {busy === "create" ? "Creating…" : "Create organization"}
      </Button>
    </Form>
  );
}
