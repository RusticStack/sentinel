"use client";
import { useEffect, useState } from "react";
import type { AllowedRepositories, Secret, SecretApproval, SecretBinding } from "@/api/administration";
import { every } from "@/api/every";
import { type Loaded, loaded } from "@/api/loaded";
import { BusyButton } from "@/components/form/busy-button";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { toast } from "@/components/form/messages";
import { useChange, why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { Command } from "@/components/page/disclosure";
import { Choices } from "@/components/form/choices";
import { Load } from "@/components/page/load";
import { Button } from "@/components/ui/button";
import { Checkbox, Switch } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { Textarea } from "@/components/ui/textarea";
import { JobFields, readJob, useKnownJobs } from "./secret-job-fields";
import { count } from "@/lib/format";
import { bindingPath, MOVED, once, receiver, RULES, secretPath } from "./secret-paths";
import { expectedVersion, nameProblem, valueProblem } from "./secret-rules";

export type SecretQuestion =
  | { of: "set"; /** The one whose value is replaced; without it, a new one. */ name?: string }
  | { of: "jobs"; name: string; shared: boolean }
  | { of: "shared" }
  | { of: "repositories"; name: string }
  | { of: "approval"; name: string };

interface SecretDialogProps {
  slug: string;
  /** Null for the secrets of the whole organization. */
  repo: string | null;
  secrets: Secret[];
  bindings: SecretBinding[];
  /** The organization's own, for a repository that may use one of them. */
  shared: Secret[];
  repositories: string[];
  onClose: () => void;
  onAsk: (next: SecretQuestion) => void;
}

/** The questions about secrets, in one script that comes with the first of them. */
export default function SecretDialogs({ asked, ...props }: SecretDialogProps & { asked: SecretQuestion }) {
  const { onClose, repo } = props;
  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent>
        {asked.of === "set" ? <SetSecret {...props} replaces={asked.name} /> : asked.of === "repositories" ? <Repositories {...props} name={asked.name} /> : asked.of === "approval" ? <Rule {...props} name={asked.name} /> : repo === null ? null : asked.of === "jobs" ? <Jobs key={asked.name} {...props} repo={repo} name={asked.name} from={asked.shared} /> : <UseShared {...props} repo={repo} />}
      </DialogContent>
    </Dialog>
  );
}

function SetSecret({ slug, repo, secrets, replaces, onClose, onAsk }: SecretDialogProps & { replaces?: string }) {
  const { busy, send } = useChange();
  const [name, setName] = useState(replaces ?? "");
  const version = expectedVersion(name, secrets);
  const { form, problems } = useForm(async (values, target): Promise<Problems | void> => {
    // From the control and not from the form's data, which writes line breaks its own way.
    const { value } = target.elements.namedItem("value") as HTMLTextAreaElement;
    const { job, step, wrong } = readJob(values);
    const [wrongName, wrongValue] = [nameProblem(name), valueProblem(value)];
    if (wrongName || wrongValue || Object.keys(wrong).length) return { name: wrongName, value: wrongValue, ...wrong };
    const result = await send("set", secretPath(slug, name, repo), { method: "PUT", raw: value, headers: once(version) }, version ? `${name} has the new value.` : `${name} is stored.`);
    if (!result.ok) return result.error.status === 409 ? { [version && replaces ? "form" : "name"]: MOVED } : { form: why(result.error) };
    if (version) return onClose();
    // Without the next step no job gets it.
    if (!repo) return onAsk({ of: "repositories", name });
    const given = await send("bind", bindingPath(slug, repo, { name, job, step }), { method: "PUT", body: { override_tenant: true } });
    if (!given.ok) toast("failed", `${name} is stored, but no job gets it yet. ${why(given.error)}`);
    onClose();
  });
  return (
    <form {...form} className="flex flex-col gap-4">
      <DialogHeader>
        <DialogTitle>{replaces ? `Replace the value of ${replaces}` : `Add a secret to ${repo ?? slug}`}</DialogTitle>
        <DialogDescription>{replaces ? "Every job that starts from now on gets the new value." : "It is written once. Nobody can read it back, only replace it."}</DialogDescription>
      </DialogHeader>
      {replaces ? null : (
        <Field label="Name" hint={version ? <span className="text-warn">{name} exists. This replaces its value.</span> : "What the pipeline calls it, such as DEPLOY_TOKEN."} error={problems.name}>
          {(wiring) => <Input {...wiring} name="name" value={name} onChange={(event) => setName(event.target.value.toUpperCase())} autoComplete="off" autoCapitalize="characters" spellCheck={false} maxLength={64} className="font-mono" />}
        </Field>
      )}
      <Field label="Value" hint="Stored exactly as it is here, line breaks included." error={problems.value}>
        {(wiring) => <Textarea {...wiring} name="value" rows={4} autoComplete="off" autoCapitalize="none" spellCheck={false} className="font-mono text-xs!" />}
      </Field>
      {repo && !version ? <RepositoryJobs slug={slug} repo={repo} problems={problems} /> : null}
      <FormProblem>{problems.form}</FormProblem>
      <DialogFooter>
        <Button onClick={onClose}>Cancel</Button>
        <BusyButton type="submit" variant="primary" busy={busy !== null}>
          {busy !== null ? "Storing…" : version ? "Replace value" : "Add secret"}
        </BusyButton>
      </DialogFooter>
    </form>
  );
}

const RepositoryJobs = ({ slug, repo, problems }: { slug: string; repo: string; problems: Problems }) => <JobFields known={useKnownJobs(slug, repo)} problems={problems} />;

/** Which jobs of a repository get a secret. */
function Jobs({ slug, repo, bindings, name, from, onClose }: SecretDialogProps & { repo: string; name: string; from: boolean }) {
  const { busy, send, press } = useChange();
  const known = useKnownJobs(slug, repo);
  const given = bindings.filter((each) => each.name === name);
  const { form, problems } = useForm(async (values): Promise<Problems | void> => {
    const { job, step, wrong } = readJob(values);
    if (Object.keys(wrong).length) return wrong;
    // A repository's own secret is meant even where the organization has one of the same name.
    const result = await send("bind", bindingPath(slug, repo, { name, job, step }), { method: "PUT", body: from ? { from_tenant: true } : { override_tenant: true } }, `${receiver({ job, step }).replace(/^e/, "E")} gets ${name}.`);
    if (!result.ok) return { form: why(result.error) };
  });
  return (
    <>
      <DialogHeader>
        <DialogTitle>Jobs that get {name}</DialogTitle>
        <DialogDescription>Two things have to agree: this list, and the job, which names the secret in the pipeline.</DialogDescription>
      </DialogHeader>
      {given.length ? (
        <ul className="divide-y rounded-md border">
          {given.map(({ job, step }) => {
            const key = `${job} ${step}`;
            return (
              <li key={key} className="flex min-h-10 items-center justify-between gap-4 py-1 pr-1.5 pl-3">
                <span className="min-w-0 break-words">
                  {receiver({ job, step }).replace(/^e/, "E")}
                  {job && known.all && !known.jobs.has(job) ? <span className="block text-xs text-warn">No job of that name yet</span> : null}
                </span>
                <BusyButton variant="ghost" size="sm" busy={busy === key} onClick={() => press(key, bindingPath(slug, repo, { name, job, step }), { method: "DELETE" }, `${name} no longer goes to ${receiver({ job, step })}. The secret stays.`, `${name} still goes there.`)}>
                  Take away<span className="sr-only"> from {receiver({ job, step })}</span>
                </BusyButton>
              </li>
            );
          })}
        </ul>
      ) : (
        <p className="text-warn">No job gets it yet. One that names it fails before its first step.</p>
      )}
      <form {...form} aria-label="Give it to a job" className="flex flex-col gap-4">
        <JobFields key={given.length} known={known} problems={problems} />
        <FormProblem>{problems.form}</FormProblem>
        <BusyButton type="submit" busy={busy === "bind"} className="self-start">
          {busy === "bind" ? "Giving…" : "Give it to this job"}
        </BusyButton>
      </form>
      <div>
        <p className="mb-1.5 text-xs text-muted-foreground">In the job, and in the step that needs it as an environment variable:</p>
        <Command>{`secrets: [${name}]`}</Command>
      </div>
      <DialogFooter>
        <Button onClick={onClose}>Close</Button>
      </DialogFooter>
    </>
  );
}

/** Lets a repository use a secret of its organization: the permission and the job in one step. */
function UseShared({ slug, repo, secrets, shared, onClose }: SecretDialogProps & { repo: string }) {
  const { busy, send } = useChange();
  const own = new Set(secrets.filter(({ active }) => active).map(({ name }) => name));
  const { form, problems } = useForm(async (values): Promise<Problems | void> => {
    const { job, step, wrong } = readJob(values);
    const name = values.secret;
    if (!name || Object.keys(wrong).length) return { ...(name ? null : { secret: "Choose a secret." }), ...wrong };
    const allowed = await send("allow", secretPath(slug, name, repo, "/allow"), { method: "PUT" });
    if (!allowed.ok) return { form: why(allowed.error) };
    const result = await send("bind", bindingPath(slug, repo, { name, job, step }), { method: "PUT", body: { from_tenant: true } }, `${repo} may use ${name}, and ${receiver({ job, step })} gets it.`);
    if (!result.ok) return { form: `${repo} may use it now, but no job gets it yet. ${why(result.error)}` };
    onClose();
  });
  return (
    <form {...form} className="flex flex-col gap-4">
      <DialogHeader>
        <DialogTitle>Use a secret of {slug} in {repo}</DialogTitle>
        <DialogDescription>Whoever can change a pipeline of {repo} can then use it.</DialogDescription>
      </DialogHeader>
      <Field label="Secret" error={problems.secret}>
        {(wiring) => (
          <NativeSelect {...wiring} name="secret" defaultValue="" className="w-full">
            <option value="" disabled>
              Choose one
            </option>
            {shared.filter(({ repositories }) => repositories !== "all").map(({ id, name }) => (
              <option key={id} value={name} disabled={own.has(name)}>
                {name}
                {own.has(name) ? ` (${repo} has its own)` : ""}
              </option>
            ))}
          </NativeSelect>
        )}
      </Field>
      <RepositoryJobs slug={slug} repo={repo} problems={problems} />
      <FormProblem>{problems.form}</FormProblem>
      <DialogFooter>
        <Button onClick={onClose}>Cancel</Button>
        <BusyButton type="submit" variant="primary" busy={busy !== null}>
          {busy !== null ? "Allowing…" : "Allow and give"}
        </BusyButton>
      </DialogFooter>
    </form>
  );
}

/** Which repositories get a secret of the whole organization: every one, or those on a list. */
function Repositories({ secrets, ...props }: SecretDialogProps & { name: string }) {
  const { slug, name, repositories, onClose } = props;
  const { busy, send } = useChange();
  const now = secrets.find((each) => each.name === name && each.active)?.repositories ?? "chosen";
  const [reach, setReach] = useState<string>(now);
  const [keep, setKeep] = useState(true);
  const [problem, setProblem] = useState<string | null>(null);
  const there = repositories.length;
  async function change() {
    setProblem(null);
    const result = await send(
      "reach",
      secretPath(slug, name, null, "/reach"),
      { method: "PUT", body: reach === "all" ? { repositories: "all" } : { repositories: "chosen", keep: keep && there > 0 } },
      reach === "all" ? `Every repository of ${slug} gets ${name}, new ones too.` : keep && there ? `${name} goes to the ${count(there, "repository", "repositories")} there are now, and to no new one.` : `No repository gets ${name} until you choose it.`,
    );
    if (!result.ok) setProblem(why(result.error));
  }
  return (
    <>
      <DialogHeader>
        <DialogTitle>Repositories that get {name}</DialogTitle>
        <DialogDescription>Every job there that names it in the pipeline gets it, so whoever can change a pipeline there can use it. A repository with a {name} of its own keeps using that.</DialogDescription>
      </DialogHeader>
      <Choices
        legend="Who gets it"
        name="reach"
        options={[
          { value: "chosen", label: "Chosen ones", hint: "Those on the list. One that is added later is not on it." },
          { value: "all", label: "All repositories, new ones too", hint: `Every one of ${slug}${there ? `, now ${there}` : ""}. For what all of them share, such as a package registry.` },
        ]}
        chosen={reach}
        onChoose={(value) => {
          setReach(value);
          setProblem(null);
        }}
      />
      {reach === now ? (
        now === "chosen" ? <Chosen {...props} /> : null
      ) : reach === "all" ? (
        <p className="text-warn">
          From now on whoever can change a pipeline in any repository of {slug} can use {name}. The list of chosen ones, and which single jobs get it, is dropped.
        </p>
      ) : there ? (
        <label className="flex cursor-pointer items-start gap-2.5">
          <Checkbox className="mt-0.5" checked={keep} onChange={(event) => setKeep(event.target.checked)} />
          <span>
            Start with the {count(there, "repository", "repositories")} there are now
            <span className="block text-xs text-muted-foreground">{keep ? "No job that gets it today loses it." : `Every job that names ${name} fails until you choose its repository.`}</span>
          </span>
        </label>
      ) : null}
      <FormProblem>{problem}</FormProblem>
      <DialogFooter>
        {reach === now ? (
          <Button onClick={onClose}>Close</Button>
        ) : (
          <>
            <Button onClick={() => setReach(now)}>Leave it</Button>
            <BusyButton variant="primary" busy={busy === "reach"} onClick={change}>
              {busy === "reach" ? "Changing…" : reach === "all" ? "Give it to all" : "Only chosen ones"}
            </BusyButton>
          </>
        )}
      </DialogFooter>
    </>
  );
}

/** Who must have approved a job before it gets the secret. */
function Rule({ slug, repo, secrets, name, onClose }: SecretDialogProps & { name: string }) {
  const { busy, send } = useChange();
  const now = secrets.find((each) => each.name === name && each.active)?.approval ?? "none";
  const [rule, setRule] = useState<SecretApproval>(now);
  const [problem, setProblem] = useState<string | null>(null);
  async function change() {
    if (rule === now) return onClose();
    setProblem(null);
    const result = await send("approval", secretPath(slug, name, repo, "/approval"), { method: "PUT", body: { approval: rule } }, `${name}: ${RULES[rule].toLowerCase()}.`);
    if (result.ok) onClose();
    else setProblem(result.error.status === 403 ? `Only an administrator of ${slug} can ask for less than now.` : why(result.error));
  }
  return (
    <>
      <DialogHeader>
        <DialogTitle>Who must approve before a job gets {name}?</DialogTitle>
        <DialogDescription>Whoever can push writes the pipeline, but not this. A job without such an approval fails before its first step.</DialogDescription>
      </DialogHeader>
      <Choices
        legend="It goes to"
        name="approval"
        options={[
          { value: "none", label: RULES.none, hint: "Nobody has to approve anything." },
          { value: "admins", label: RULES.admins, hint: "The job needs an approval in its pipeline, by: admins, which is what it has unless it says otherwise." },
          { value: "not_author", label: RULES.not_author, hint: "The job also needs not_author: true. Alone in an organization, nobody could approve your own runs." },
        ]}
        chosen={rule}
        onChoose={(value) => {
          setRule(value as SecretApproval);
          setProblem(null);
        }}
      />
      <FormProblem>{problem}</FormProblem>
      <DialogFooter>
        <Button onClick={onClose}>Cancel</Button>
        <BusyButton variant="primary" busy={busy === "approval"} onClick={change}>
          {busy === "approval" ? "Saving…" : "Save"}
        </BusyButton>
      </DialogFooter>
    </>
  );
}

/** The list. Each switch takes effect at once. */
function Chosen({ slug, name, repositories }: Pick<SecretDialogProps, "slug" | "repositories"> & { name: string }) {
  const { busy, press, sendEach } = useChange();
  const [problem, setProblem] = useState<string | null>(null);
  const [allowed, setAllowed] = useState<Loaded<AllowedRepositories["repos"]> | null>(null);
  const [asked, setAsked] = useState(0);
  const [text, setText] = useState("");
  useEffect(() => {
    const stop = new AbortController();
    const repos: AllowedRepositories["repos"] = [];
    every<AllowedRepositories>(secretPath(slug, name, null, "/allow"), stop.signal, (page) => repos.push(...page.repos)).then((read) => setAllowed(read.ok ? loaded(repos) : read), () => {});
    return () => stop.abort();
  }, [slug, name, asked]);

  /** The permission, and the jobs with it: without one of them a repository has gained nothing. */
  async function allow(key: string, repos: string[]) {
    setProblem(null);
    const { made, fault } = await sendEach(
      key,
      repos.map((repo) => [
        { path: secretPath(slug, name, repo, "/allow"), options: { method: "PUT" } },
        // One that has a secret of this name of its own keeps using that.
        { path: bindingPath(slug, repo, { name, job: "", step: "" }), options: { method: "PUT", body: { from_tenant: true } }, keeps: true },
      ]),
    );
    if (made) toast("done", `${made === 1 && repos[0] ? `${repos[0]} gets` : `${made} repositories get`} ${name}.`);
    if (fault) setProblem(`${made ? `${made} of ${repos.length} may use it now, the rest not.` : "Nothing changed."} ${why(fault)}`);
    setAsked((n) => n + 1);
  }

  async function change(repo: string, on: boolean) {
    if (on) return allow(repo, [repo]);
    await press(repo, secretPath(slug, name, repo, "/allow"), { method: "DELETE" }, `${repo} may no longer use ${name}.`, `${repo} may still use ${name}.`);
    setAsked((n) => n + 1);
  }

  return allowed ? (
        <Load of={allowed} what="which repositories may use it" inside onRetry={() => setAsked((n) => n + 1)}>
          {(repos) => {
            const has = new Set(repos.map((repo) => repo.name));
            const all = [...new Set([...repos.map((repo) => repo.name), ...repositories])].sort((a, b) => a.localeCompare(b, "en", { numeric: true }));
            const shown = all.filter((repo) => repo.toLowerCase().includes(text.trim().toLowerCase()));
            const without = shown.filter((repo) => !has.has(repo));
            return (
              <>
                {all.length >= 12 ? <Input type="search" aria-label="Find a repository" placeholder="Find a repository" value={text} onChange={(event) => setText(event.target.value)} autoComplete="off" spellCheck={false} /> : null}
                <ul className="max-h-80 divide-y overflow-auto rounded-md border">
                  {shown.map((repo) => (
                    <li key={repo}>
                      <label className="flex min-h-10 cursor-pointer items-center justify-between gap-4 px-3 py-1.5 hover:bg-muted">
                        <span className="min-w-0 break-all">{repo}</span>
                        <Switch aria-label={`${repo} may use ${name}`} checked={has.has(repo)} disabled={busy === repo} onChange={() => change(repo, !has.has(repo))} />
                      </label>
                    </li>
                  ))}
                  {shown.length ? null : <li className="px-3 py-2.5 text-muted-foreground">{all.length ? "No repository matches." : `${slug} has no repository yet.`}</li>}
                </ul>
                <div className="flex min-h-7 flex-wrap items-center justify-between gap-x-4 gap-y-2">
                  <p className="text-xs text-muted-foreground">
                    {has.size ? `${has.size} of ${all.length} may use it.` : "None may use it yet, so no job gets it."}
                  </p>
                  {without.length > 1 ? (
                    <BusyButton size="sm" busy={busy === "all"} onClick={() => allow("all", without)}>
                      {busy === "all" ? "Allowing…" : `Allow ${without.length === all.length ? "all" : text ? "these" : "the other"} ${without.length}`}
                    </BusyButton>
                  ) : null}
                </div>
                <FormProblem>{problem}</FormProblem>
              </>
            );
          }}
        </Load>
      ) : (
        <div role="status">
          <span className="sr-only">Reading which repositories may use it</span>
          <Skeleton className="h-32" />
        </div>
      );
}
