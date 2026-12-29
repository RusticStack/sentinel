"use client";
import { useState } from "react";
import type { Role } from "@/api/administration";
import { BusyButton } from "@/components/form/busy-button";
import { Choices } from "@/components/form/choices";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { toast } from "@/components/form/messages";
import { ShowOnce } from "@/components/form/show-once";
import { why } from "@/components/form/use-change";
import { useForm } from "@/components/form/use-form";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { emailProblem } from "@/lib/fields";
import { invitationLink } from "@/lib/github-app";
import { ReasonQuestion, useAccessChange } from "./reason";
import { invitationsPath, memberPath, ROLES } from "./words";

const USER = /^usr_[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const DAYS = 7;

/**
 * One question for everybody. The controller tells nobody whether an address has an account, so a name is not looked up:
 * an address gets an invitation, and only an ID, which the person hands over, adds at once.
 */
export default function AddPeopleDialog({ slug, invites, onClose, onAdded }: { slug: string; /** False where GitHub is connected: the controller sends no invitations then. */ invites: boolean; onClose: () => void; /** Somebody who sees nothing yet. */ onAdded: (user: string, role: Role) => void }) {
  const { busy, send } = useAccessChange();
  const [link, setLink] = useState<{ email: string; url: string } | null>(null);
  const [role, setRole] = useState<string>("reader");
  const later = role === "admin" ? "" : " Once they have joined, give them repositories under Members: they see none before that.";
  const { form, problems } = useForm(async ({ who = "", role = "" }) => {
    const text = who.trim();
    if (!text) return { who: invites ? "Enter an email address or a user ID." : "Enter the person's user ID." };
    if (text.startsWith("usr_")) {
      if (!USER.test(text)) return { who: "Part of this ID is missing. The person can copy all of it from their account page." };
      const result = await send("add", memberPath(slug, text), { method: "PUT", body: { role } }, role === "admin" ? "Added as an administrator." : undefined);
      if (result.ok) return role === "admin" ? onClose() : onAdded(text, role as Role);
      return result.error.status === 404 ? { who: "No active account has this ID." } : { form: why(result.error) };
    }
    if (!invites) return { who: "This is not a user ID. It starts with usr_ and is on the person's account page." };
    const wrong = emailProblem(text);
    if (wrong) return { who: text.includes("@") ? wrong : "Enter a whole email address or a user ID. A name is not enough, because Sentinel does not tell who has an account." };
    const result = await send<{ delivery: "email" | "link"; token?: string; sign_in_code?: string | null }>("add", invitationsPath(slug), { body: { email: text, role, expires_in_secs: DAYS * 86_400 } });
    if (!result.ok) return { form: why(result.error) };
    const { delivery, token, sign_in_code } = result.value;
    if (delivery === "link" && token) return setLink({ email: text, url: invitationLink(location.origin, token, sign_in_code) });
    toast("done", `An invitation is on its way to ${text}. It works for ${DAYS} days.${later}`);
    onClose();
  });

  if (link) {
    return (
      <Dialog open>
        <DialogContent closeButton={false}>
          <DialogHeader>
            <DialogTitle>Send this link to {link.email}</DialogTitle>
            <DialogDescription>This deployment sends no email, so the link is yours to pass on. It is shown only now, works for {DAYS} days, and only for the account that confirms this address.{later}</DialogDescription>
          </DialogHeader>
          <ShowOnce secrets={[link.url]} done="I have the link" onDone={onClose} />
        </DialogContent>
      </Dialog>
    );
  }
  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent>
        <form {...form} className="flex flex-col gap-4">
          <DialogHeader>
            <DialogTitle>Add people to {slug}</DialogTitle>
            {invites ? null : <DialogDescription>GitHub is connected here, so there are no invitations by email. The person signs in once, then gives you their ID.</DialogDescription>}
          </DialogHeader>
          <Field label={invites ? "Email address or user ID" : "User ID"} hint={invites ? "An address gets an invitation. An ID, from the person's account page, adds them at once." : "It is on the person's account page."} error={problems.who}>
            {(wiring) => <Input {...wiring} name="who" autoComplete="off" autoCapitalize="none" spellCheck={false} />}
          </Field>
          <Choices legend="Role" name="role" options={ROLES} chosen={role} onChoose={setRole} />
          <ReasonQuestion />
          <FormProblem>{problems.form}</FormProblem>
          <DialogFooter>
            <Button onClick={onClose}>Cancel</Button>
            <BusyButton type="submit" variant="primary" busy={busy === "add"}>
              {busy === "add" ? "Adding…" : "Add"}
            </BusyButton>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
