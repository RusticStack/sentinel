"use client";
import { BusyButton } from "@/components/form/busy-button";
import { Choices } from "@/components/form/choices";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { why } from "@/components/form/use-change";
import { useForm } from "@/components/form/use-form";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Link } from "@/components/ui/link";
import { useAccessChange } from "./reason";
import { memberPath, ROLES } from "./words";

const USER = /^usr_[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

export default function AddMemberDialog({ slug, invites, onClose }: { slug: string; invites: string | null; onClose: () => void }) {
  const { busy, send } = useAccessChange();
  const { form, problems } = useForm(async (values) => {
    const user = (values.user ?? "").trim();
    if (!USER.test(user)) return { user: user ? "This is not a user ID. It starts with usr_ and is on the person's account page." : "Enter the person's user ID." };
    const result = await send("add", memberPath(slug, user), { method: "PUT", body: { role: values.role } }, "Added. They see the repositories you give them next.");
    if (result.ok) return onClose();
    return result.error.status === 404 ? { user: "No active account has this ID." } : { form: why(result.error) };
  });
  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent>
        <form {...form} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>Add a member to {slug}</DialogTitle>
            <DialogDescription>
              For somebody who has an account here.
              {invites ? (
                <>
                  {" "}
                  Anybody else gets{" "}
                  <Link href={invites as "/"} className="text-foreground underline decoration-line-strong hover:decoration-current">
                    an invitation
                  </Link>
                  .
                </>
              ) : null}
            </DialogDescription>
          </DialogHeader>
          <Field label="User ID" hint="It is on the person's account page." error={problems.user}>
            {(wiring) => <Input {...wiring} name="user" placeholder="usr_…" autoComplete="off" autoCapitalize="none" spellCheck={false} className="font-mono" />}
          </Field>
          <Choices legend="Role" name="role" options={ROLES} chosen="reader" />
          <FormProblem>{problems.form}</FormProblem>
          <DialogFooter>
            <Button onClick={onClose}>Cancel</Button>
            <BusyButton type="submit" variant="primary" busy={busy === "add"}>
              {busy === "add" ? "Adding…" : "Add member"}
            </BusyButton>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
