"use client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import type { Role, MemberAccess } from "@/api/administration";
import { BusyButton } from "@/components/form/busy-button";
import { Choices } from "@/components/form/choices";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { ShowOnce } from "@/components/form/show-once";
import { why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { Command } from "@/components/page/disclosure";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { DAY, days } from "@/lib/amounts";
import { utc } from "@/lib/format";
import { serviceAccountHref } from "@/lib/places";
import { ReasonQuestion, useAccessChange } from "./reason";
import { LASTS, SCOPES, SERVICE_ROLES, servicePath } from "./service-words";

interface About {
  slug: string;
  user: string;
  account: string;
  role: Role;
  repositories: string[];
}

export type ServiceQuestion =
  | { of: "create"; slug: string }
  | ({ of: "token" } & About)
  | ({ of: "access"; given: MemberAccess["repositories"] } & About);

type Closing = { onClose: () => void };

/** The questions about service accounts, in one script that comes with the first of them. */
export default function ServiceDialogs({ onClose, ...asked }: ServiceQuestion & Closing) {
  const [once, setOnce] = useState(false);
  return (
    <Dialog open onOpenChange={(open) => open || once || onClose()}>
      <DialogContent closeButton={!once}>
        {asked.of === "create" ? <Create {...asked} onClose={onClose} /> : asked.of === "token" ? <Token {...asked} onClose={onClose} onIssued={() => setOnce(true)} /> : <GiveRepository {...asked} onClose={onClose} />}
      </DialogContent>
    </Dialog>
  );
}

const Ends = ({ onClose, busy, doing, action }: Closing & { busy: boolean; doing: string; action: string }) => (
  <DialogFooter>
    <Button onClick={onClose}>Cancel</Button>
    <BusyButton type="submit" variant="primary" busy={busy}>
      {busy ? doing : action}
    </BusyButton>
  </DialogFooter>
);

function Create({ slug, onClose }: { slug: string } & Closing) {
  const router = useRouter();
  const { busy, send } = useAccessChange();
  const { form, problems } = useForm(async (values): Promise<Problems | void> => {
    const name = (values.name ?? "").trim();
    if (!name) return { name: "Enter a name." };
    const result = await send<{ user: string }>("create", `/api/v1/tenants/${encodeURIComponent(slug)}/service-accounts`, { body: { name, role: values.role } }, `${name} is created. Now give it a repository and a token.`);
    if (!result.ok) return { form: why(result.error) };
    router.push(serviceAccountHref(slug, result.value.user));
  });
  return (
    <form {...form} className="flex flex-col gap-4">
      <DialogHeader>
        <DialogTitle>Create a service account</DialogTitle>
        <DialogDescription>It starts with nothing: you give it repositories and a token next.</DialogDescription>
      </DialogHeader>
      <Field label="Name" hint="What it is for, such as release-bot." error={problems.name}>
        {(wiring) => <Input {...wiring} name="name" autoComplete="off" spellCheck={false} maxLength={128} />}
      </Field>
      <Choices legend="Role" name="role" options={SERVICE_ROLES} chosen="operator" />
      <ReasonQuestion />
      <FormProblem>{problems.form}</FormProblem>
      <Ends onClose={onClose} busy={busy === "create"} doing="Creating…" action="Create account" />
    </form>
  );
}

function Token({ slug, user, account, role, repositories, onClose, onIssued }: About & Closing & { onIssued: () => void }) {
  const { busy, send } = useAccessChange();
  const [token, setToken] = useState<{ name: string; secret: string; until: number } | null>(null);
  // A reader's token that may start runs would be refused each time it tries.
  const scopes = SCOPES.filter(({ value }) => role !== "reader" || !["runs:write", "secrets:write"].includes(value));
  const { form, problems } = useForm(async (values, target): Promise<Problems | void> => {
    const name = (values.name ?? "").trim();
    const scope = new FormData(target).getAll("scope").join(" ");
    if (!name || !scope) return { name: name ? undefined : "Enter a name, so that you know later which one to revoke.", scope: scope ? undefined : "Choose what the token may do." };
    const result = await send<{ refresh_token: string; expires_ms: number }>("issue", servicePath(slug, user, "grants"), {
      body: { name, scope, expires_in_ms: Number(values.days) * DAY, ...(values.repo ? { repo: values.repo } : null) },
    });
    if (!result.ok) return { form: why(result.error) };
    setToken({ name, secret: result.value.refresh_token, until: result.value.expires_ms });
    onIssued();
  });
  if (token) {
    return (
      <>
        <DialogHeader>
          <DialogTitle>Store the token {token.name}</DialogTitle>
          <DialogDescription>It is shown only now. It works until {utc(token.until)}, and only for the machine that signs in with it first.</DialogDescription>
        </DialogHeader>
        <div>
          <p className="mb-1.5 text-xs text-muted-foreground">On that machine, beside the downloaded file. The file can go afterwards.</p>
          <Command>{`sentinel auth login --server ${location.origin} --grant-file sentinel.token`}</Command>
        </div>
        <ShowOnce secrets={[token.secret]} file="sentinel.token" done="I have stored it" onDone={onClose} />
      </>
    );
  }
  return (
    <form {...form} className="flex flex-col gap-4">
      <DialogHeader>
        <DialogTitle>Issue a token for {account}</DialogTitle>
        <DialogDescription>One machine signs in with it once, and stays signed in until the token ends.</DialogDescription>
      </DialogHeader>
      <Field label="Name" hint="Where it is used, such as the machine's name." error={problems.name}>
        {(wiring) => <Input {...wiring} name="name" autoComplete="off" spellCheck={false} maxLength={128} />}
      </Field>
      <fieldset aria-describedby={problems.scope ? "scope-error" : undefined}>
        <legend className="mb-1.5 font-medium">It may</legend>
        <div className="grid gap-x-4 rounded-md border px-3 py-1.5 sm:grid-cols-2">
          {scopes.map(({ value, label }) => (
            <label key={value} className="flex min-h-8 cursor-pointer items-center gap-2.5 pointer-coarse:min-h-10">
              <Checkbox name="scope" value={value} defaultChecked={["runs:read", "runs:write", "logs:read"].includes(value)} />
              {label}
            </label>
          ))}
        </div>
        {problems.scope ? (
          <p id="scope-error" className="mt-1.5 text-xs text-fail">
            {problems.scope}
          </p>
        ) : null}
      </fieldset>
      <div className="grid items-start gap-4 sm:grid-cols-[minmax(0,1fr)_8rem]">
        <Field label="In">
          {(wiring) => (
            <NativeSelect {...wiring} name="repo" defaultValue="" className="w-full">
              <option value="">Every repository it is given</option>
              {repositories.map((name) => (
                <option key={name}>{name}</option>
              ))}
            </NativeSelect>
          )}
        </Field>
        <Field label="Ends after">
          {(wiring) => (
            <NativeSelect {...wiring} name="days" defaultValue="30" className="w-full">
              {LASTS.map((each) => (
                <option key={each} value={each}>
                  {days(each * DAY)}
                </option>
              ))}
            </NativeSelect>
          )}
        </Field>
      </div>
      <ReasonQuestion />
      <FormProblem>{problems.form}</FormProblem>
      <Ends onClose={onClose} busy={busy === "issue"} doing="Issuing…" action="Issue token" />
    </form>
  );
}

const LEVELS = [
  { value: "none", label: "None", hint: "Takes away what it has there.", access: [] },
  { value: "read", label: "Read", hint: "Sees runs, logs and artifacts.", access: ["read"] },
  { value: "run", label: "Read and run", hint: "Can also start, cancel and repeat runs.", access: ["read", "run"] },
];

function GiveRepository({ slug, user, account, role, repositories, given, onClose }: About & Closing & { given: MemberAccess["repositories"] }) {
  const { busy, send } = useAccessChange();
  const [level, setLevel] = useState("");
  const [publish, setPublish] = useState(false);
  const [secrets, setSecrets] = useState(false);
  const { form, problems } = useForm(async ({ repo }): Promise<Problems | void> => {
    const given = LEVELS.find(({ value }) => value === level)?.access;
    const access = given?.length ? [...given, ...(publish && level === "run" ? ["publish"] : []), ...(secrets ? ["secrets"] : [])] : given;
    if (!repo || !access) return { repo: repo ? undefined : "Choose a repository.", access: access ? undefined : "Choose what it may do." };
    const result = await send("access", `${servicePath(slug, user, "repos")}/${encodeURIComponent(repo)}`, { method: "PUT", body: { access } }, access.length ? `${account} may ${level === "run" ? "read and run" : "read"} ${repo}.` : `${account} has no access to ${repo} any more.`);
    if (!result.ok) return { form: why(result.error) };
    onClose();
  });
  return (
    <form {...form} className="flex flex-col gap-4">
      <DialogHeader>
        <DialogTitle>Give {account} a repository</DialogTitle>
        <DialogDescription>This replaces what it may do there now.</DialogDescription>
      </DialogHeader>
      <Field label="Repository" error={problems.repo}>
        {(wiring) => (
          <NativeSelect
            {...wiring}
            name="repo"
            defaultValue=""
            className="w-full"
            onChange={(event) => {
              const now = given.find(({ name }) => name === event.target.value)?.access;
              setLevel(now?.includes("run") ? "run" : now?.length ? "read" : "none");
              setPublish(now?.includes("publish") ?? false);
              setSecrets(now?.includes("secrets") ?? false);
            }}
          >
            <option value="" disabled>
              Choose one
            </option>
            {repositories.map((name) => (
              <option key={name}>{name}</option>
            ))}
          </NativeSelect>
        )}
      </Field>
      <Choices legend="Access from now on" name="access" options={LEVELS.map(({ value, label, hint }) => ({ value, label, hint: value === "run" && role === "reader" ? `${hint} No effect while its role is Reader.` : hint }))} chosen={level} onChoose={setLevel} error={problems.access} />
      {level === "run" ? (
        <label className="flex cursor-pointer items-start gap-2.5">
          <Checkbox name="publish" checked={publish} onChange={(event) => setPublish(event.target.checked)} className="mt-0.5" />
          <span className="min-w-0">
            May also publish
            <span className="block text-xs text-muted-foreground">Runs it starts by hand may write to the repository on GitHub, where a job declares that.</span>
          </span>
        </label>
      ) : null}
      {level === "none" ? null : (
        <label className="flex cursor-pointer items-start gap-2.5">
          <Checkbox name="secrets" checked={secrets} onChange={(event) => setSecrets(event.target.checked)} className="mt-0.5" />
          <span className="min-w-0">
            May also set the repository's secrets
            <span className="block text-xs text-muted-foreground">With a token that allows it.{role === "reader" ? " No effect while its role is Reader." : ""} Nobody can read a secret back.</span>
          </span>
        </label>
      )}
      <ReasonQuestion />
      <FormProblem>{problems.form}</FormProblem>
      <Ends onClose={onClose} busy={busy === "access"} doing="Saving…" action="Replace access" />
    </form>
  );
}
