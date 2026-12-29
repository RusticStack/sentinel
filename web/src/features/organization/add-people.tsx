"use client";
import { useEffect, useState } from "react";
import type { Role } from "@/api/administration";
import { every } from "@/api/every";
import { type Loaded, loaded } from "@/api/loaded";
import type { Repositories } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { Choices } from "@/components/form/choices";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { toast } from "@/components/form/messages";
import { ShowOnce } from "@/components/form/show-once";
import { why } from "@/components/form/use-change";
import { useForm } from "@/components/form/use-form";
import { Load } from "@/components/page/load";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { emailProblem } from "@/lib/fields";
import { count, tooMany } from "@/lib/format";
import { invitationLink } from "@/lib/github-app";
import { ReasonQuestion, useAccessChange } from "./reason";
import { byName, RepositoryChoice } from "./repository-choice";
import { invitationsPath, memberPath, ROLES } from "./words";

const USER = /^usr_[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const DAYS = 7;

type Opens = "chosen" | "all" | "none";

/**
 * One question for everybody. The controller tells nobody whether an address has an account, so a name is not looked up:
 * an address gets an invitation, and only an ID, which the person hands over, adds at once.
 */
export default function AddPeopleDialog({ slug, invites, onClose, onAdded }: { slug: string; /** False where GitHub is connected: the controller sends no invitations then. */ invites: boolean; onClose: () => void; /** Somebody who sees nothing yet. */ onAdded: (user: string, role: Role) => void }) {
  const { busy, send } = useAccessChange();
  const [link, setLink] = useState<{ email: string; url: string } | null>(null);
  const [role, setRole] = useState<string>("reader");
  const [who, setWho] = useState("");
  const [opens, setOpens] = useState<Opens>("chosen");
  const [chosen, setChosen] = useState<ReadonlySet<string>>(new Set());
  const [repositories, setRepositories] = useState<Loaded<string[]> | null>(null);
  const [asked, setAsked] = useState(0);
  // An ID adds at once, and the repositories are the next question.
  const asks = invites && role !== "admin" && !who.trim().startsWith("usr_");
  useEffect(() => {
    if (!invites) return;
    const stop = new AbortController();
    const names: string[] = [];
    every<Repositories>(`/api/v1/tenants/${encodeURIComponent(slug)}/repos`, stop.signal, ({ repos }) => names.push(...repos.map(({ name }) => name))).then(
      (read) => setRepositories(read.ok ? loaded(names.sort(byName)) : read),
      () => {},
    );
    return () => stop.abort();
  }, [slug, invites, asked]);
  const none = repositories?.ok === true && !repositories.value.length;
  const sees = role === "admin" ? "" : opens === "none" || none ? " They see no repository until you give them one under Members." : opens === "all" ? " They see every repository there is when they join." : ` They see ${chosen.size === 1 ? [...chosen][0] : count(chosen.size, "repository", "repositories")} as soon as they join.`;
  const { form, problems } = useForm(async ({ who = "", role = "" }): Promise<Record<string, string | undefined> | void> => {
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
    if (asks && !none && opens === "chosen" && !chosen.size) return { repositories: "Choose a repository, or say that they get none yet." };
    // As much as the role lets them: the controller takes the smaller of the two in any case.
    const given = asks && !none && opens !== "none" ? { repositories: opens === "all" ? "all" : [...chosen], access: role === "operator" ? ["read", "run"] : ["read"] } : null;
    const result = await send<{ delivery: "email" | "link"; token?: string; sign_in_code?: string | null }>("add", invitationsPath(slug), { body: { email: text, role, expires_in_secs: DAYS * 86_400, ...given } });
    if (!result.ok) return { form: result.error.details?.reason === "invitation_limit" ? tooMany(result.error.details, "invitations in an hour") : why(result.error) };
    const { delivery, token, sign_in_code } = result.value;
    if (delivery === "link" && token) return setLink({ email: text, url: invitationLink(location.origin, token, sign_in_code) });
    toast("done", `An invitation is on its way to ${text}. It works for ${DAYS} days.${sees}`);
    onClose();
  });

  if (link) {
    return (
      <Dialog open>
        <DialogContent closeButton={false}>
          <DialogHeader>
            <DialogTitle>Send this link to {link.email}</DialogTitle>
            <DialogDescription>No email was sent, so the link is yours to pass on. It is shown only now, works for {DAYS} days, and only for the account that confirms this address.{sees}</DialogDescription>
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
            {(wiring) => <Input {...wiring} name="who" value={who} onChange={(event) => setWho(event.target.value)} autoComplete="off" autoCapitalize="none" spellCheck={false} />}
          </Field>
          <Choices legend="Role" name="role" options={ROLES} chosen={role} onChoose={setRole} />
          {asks && !none ? (
            <Choices
              legend="Repositories they see from the start"
              name="opens"
              options={[
                { value: "chosen", label: "Chosen ones", hint: "The others are not even listed for them." },
                { value: "all", label: "All of them", hint: `Every repository there is when they join${repositories?.ok ? `, now ${repositories.value.length}` : ""}. One that is added later is given on its own.` },
                { value: "none", label: "None yet", hint: "They can join, and see nothing until you give them a repository." },
              ]}
              chosen={opens}
              onChoose={(value) => setOpens(value as Opens)}            />
          ) : null}
          {asks && !none && opens === "chosen" ? (
            repositories ? (
              <Load of={repositories} what={`the repositories of ${slug}`} inside onRetry={() => setAsked((n) => n + 1)}>
                {(names) => <RepositoryChoice names={names} chosen={chosen} onChoose={setChosen} />}
              </Load>
            ) : (
              <div role="status">
                <span className="sr-only">Reading the repositories</span>
                <Skeleton className="h-40" />
              </div>
            )
          ) : null}
          {problems.repositories ? <FormProblem>{problems.repositories}</FormProblem> : null}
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
