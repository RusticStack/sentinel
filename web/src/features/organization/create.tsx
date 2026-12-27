"use client";
import { useRouter } from "next/navigation";
import { slugProblem } from "@/lib/fields";
import { organizationHref } from "@/lib/places";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { type Problems, useForm } from "@/ui/form";
import { Form } from "@/ui/form-parts";
import { useChange, why } from "@/ui/use-change";

/** `platform`: created by an administrator of the platform for somebody else, so it starts without members. */
export function CreateOrganization({ platform = false }: { platform?: boolean }) {
  const router = useRouter();
  const { busy, send } = useChange();
  const { form, problems } = useForm(submit);

  async function submit(values: Record<string, string>): Promise<Problems | void> {
    const slug = (values.slug ?? "").trim();
    const wrong = slugProblem(slug);
    if (wrong) return { slug: wrong };
    const result = await send("create", platform ? "/api/v1/admin/tenants" : "/api/v1/orgs", { body: { slug } }, `${slug} is created.`);
    if (result.ok) return router.push(organizationHref(slug, platform ? "members" : ""));
    const { error } = result;
    if (error.status === 409) return { slug: platform ? "This name is taken." : "This name cannot be used. Choose another one." };
    if (error.status === 400) return { slug: "This name is reserved or not allowed." };
    if (error.status === 403 && error.code !== "declined") return { form: "You may not create organizations here. Ask a platform administrator to create one for you." };
    if (error.code === "quota_exceeded") return { form: "You have created as many organizations as you may for now: 3 in an hour, 10 in all." };
    return { form: why(error) };
  }

  return (
    <Form {...form} label="Create an organization" error={problems.form}>
      <Field label="Name" hint="2 to 63 lowercase letters, digits and hyphens. It is part of addresses and cannot be changed." error={problems.slug} className="max-w-sm">
        {(wiring) => <input {...wiring} name="slug" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={63} className="field" />}
      </Field>
      <Button type="submit" busy={busy === "create"}>
        {busy === "create" ? "Creating…" : "Create organization"}
      </Button>
    </Form>
  );
}
