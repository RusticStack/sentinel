"use client";
import { useRouter } from "next/navigation";
import { BusyButton } from "@/components/form/busy-button";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { useChange, why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { slugProblem } from "@/lib/fields";
import { organizationHref } from "@/lib/places";

export default function CreateDialog({ onClose }: { onClose: () => void }) {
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
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent>
        <form {...form} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>Create an organization</DialogTitle>
            <DialogDescription>It starts without members. You add its first administrator next.</DialogDescription>
          </DialogHeader>
          <Field label="Name" hint="2 to 63 lowercase letters, digits and hyphens. It is part of addresses and cannot be changed." error={problems.slug}>
            {(wiring) => <Input {...wiring} name="slug" autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={63} />}
          </Field>
          <FormProblem>{problems.form}</FormProblem>
          <DialogFooter>
            <Button onClick={onClose}>Cancel</Button>
            <BusyButton type="submit" variant="primary" busy={busy === "create"}>
              {busy === "create" ? "Creating…" : "Create organization"}
            </BusyButton>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
