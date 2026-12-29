"use client";
import { useState } from "react";
import type { Access, Member, RepositoryGrants } from "@/api/administration";
import { BusyButton } from "@/components/form/busy-button";
import { Choices } from "@/components/form/choices";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { NativeSelect } from "@/components/ui/native-select";
import { ReasonQuestion, useAccessChange } from "./reason";
import { memberName } from "./words";

const ACCESS = {
  none: { label: "None", hint: "Takes away what they have here.", access: [] },
  read: { label: "Read", hint: "Sees runs, logs and artifacts.", access: ["read"] },
  run: { label: "Read and run", hint: "Can also start, cancel and repeat runs. For a reader this has no effect until they become an operator.", access: ["read", "run"] },
} as const;

const levelOf = (access: Access[] | undefined) => (access?.includes("run") ? "run" : access?.includes("read") ? "read" : "none");

/**
 * Opens on what somebody was given here, and on nothing before somebody is chosen: a form that opened on "read" would
 * quietly take the rest away from somebody who has more.
 */
export default function AccessDialog({ slug, repository, members, complete, grants, onClose }: { slug: string; repository: string; members: Member[]; complete: boolean; grants: RepositoryGrants["grants"]; onClose: () => void }) {
  const { busy, send } = useAccessChange();
  const [chosen, setChosen] = useState("");
  const [user, setUser] = useState("");
  const [publish, setPublish] = useState(false);
  const [secrets, setSecrets] = useState(false);
  const member = members.find((each) => each.user === user);
  const { form, problems } = useForm(async (): Promise<Problems | void> => {
    if (!member || !chosen) return { ...(member ? null : { member: "Choose somebody." }), ...(chosen ? null : { access: "Choose what they may do." }) };
    const access = [...ACCESS[chosen as keyof typeof ACCESS].access, ...(publish && chosen === "run" ? ["publish"] : []), ...(secrets && chosen !== "none" ? ["secrets"] : [])];
    const tenant = `/api/v1/tenants/${encodeURIComponent(slug)}`;
    const path = member.kind === "service" ? `${tenant}/service-accounts/${member.user}/repos/${encodeURIComponent(repository)}` : `${tenant}/repos/${encodeURIComponent(repository)}/grants/${member.user}`;
    const result = await send("access", path, { method: "PUT", body: { access } }, access.length ? `${memberName(member)} has the new access.` : `${memberName(member)} has no access to ${repository} any more.`);
    if (!result.ok) return { form: why(result.error) };
    onClose();
  });
  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Set access to {repository}</DialogTitle>
          <DialogDescription>This replaces what they may do here now.</DialogDescription>
        </DialogHeader>
        <form {...form} className="flex flex-col gap-4">
          <Field label="Member" hint={complete ? undefined : "Only the first 1,000 members are listed."} error={problems.member}>
            {(wiring) => (
              <NativeSelect {...wiring} name="member" value={user} onChange={(event) => {
                  setUser(event.target.value);
                  const now = grants.find((each) => each.user === event.target.value)?.access;
                  setChosen(levelOf(now));
                  setPublish(now?.includes("publish") ?? false);
                  setSecrets(now?.includes("secrets") ?? false);
                }} className="w-full">
                <option value="" disabled>
                  Choose one
                </option>
                {members.map((each) => (
                  <option key={each.user} value={each.user}>
                    {memberName(each)}
                    {each.kind === "service" ? " (service account)" : ""}
                  </option>
                ))}
              </NativeSelect>
            )}
          </Field>
          <Choices legend="Access from now on" name="access" options={Object.entries(ACCESS).map(([value, { label, hint }]) => ({ value, label, hint }))} chosen={chosen} onChoose={setChosen} error={problems.access} />
          {chosen === "run" ? (
            <label className="flex cursor-pointer items-start gap-2.5">
              <Checkbox name="publish" checked={publish} onChange={(event) => setPublish(event.target.checked)} className="mt-0.5" />
              <span className="min-w-0">
                May also publish
                <span className="block text-xs text-muted-foreground">Runs they start by hand may write to the repository on GitHub, where a job declares that.</span>
              </span>
            </label>
          ) : null}
          {chosen === "none" ? null : (
            <label className="flex cursor-pointer items-start gap-2.5">
              <Checkbox name="secrets" checked={secrets} onChange={(event) => setSecrets(event.target.checked)} className="mt-0.5" />
              <span className="min-w-0">
                May also set the repository&apos;s secrets
                <span className="block text-xs text-muted-foreground">Nobody can read a secret back, with this or without.</span>
              </span>
            </label>
          )}
          <ReasonQuestion />
          <FormProblem>{problems.form}</FormProblem>
          <DialogFooter>
            <Button onClick={onClose}>Cancel</Button>
            <BusyButton type="submit" variant="primary" busy={busy === "access"}>
              {busy === "access" ? "Saving…" : "Replace access"}
            </BusyButton>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
