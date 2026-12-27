"use client";
import { useRouter } from "next/navigation";
import { slugProblem } from "@/lib/fields";
import { organizationHref } from "@/lib/places";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { type Problems, useForm } from "@/ui/form";
import { Form } from "@/ui/form-parts";
import { useChange, why } from "@/ui/use-change";

/** Created by an administrator of the platform for somebody else, so it starts without members. */
export function CreateOrganization() {
  const router = useRouter();
  const { busy, send } = useChange();
  const { form, problems } = useForm(submit);

  async function submit(values: Record<string, string>): Promise<Problems | void> {
    const slug = (values.slug ?? "").trim();
    const wrong = slugProblem(slug);
    if (wrong) return { slug: wrong };
    const result = await send("create", "/api/v1/admin/tenants", { body: { slug } }, `${slug} is created.`);
    if (result.ok) return router.push(organizationHref(slug, "members"));
    const { error } = result;
    if (error.status === 409) return { slug: "This name is taken." };
    if (error.status === 400) return { slug: "This name is reserved or not allowed." };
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
