"use client";
import { useRouter } from "next/navigation";
import { useEffect, useRef, useState } from "react";
import type { ActionsImport, ActionsImports } from "@/api/administration";
import { get } from "@/api/browser";
import type { Fault, Loaded } from "@/api/loaded";
import { BusyButton } from "@/components/form/busy-button";
import { Field } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { useChange, why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { Command } from "@/components/page/disclosure";
import { Load, sentence } from "@/components/page/load";
import { CopyButton } from "@/components/run/copy-button";
import { useChanges } from "@/components/shell/changes";
import { StateGlyph } from "@/components/state";
import { Ago, At } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { count } from "@/lib/format";
import { now } from "@/lib/now";
import { importsPath } from "./secret-paths";
import { importedNames } from "./secret-rules";

/** The delivery of a run is told like any other change of the repository. */
const TOPICS = ["repositories", "shown"] as const;
/** Reasons that do not stand in the way of a runner in the same network. */
const PRIVATE = ["private_address", "tailnet_only", "single_label_host"];

interface SecretImportProps {
  slug: string;
  repo: string;
  onClose: () => void;
}

/** Brings the secrets of a repository over from GitHub Actions: with the CLI, or with a file put on a branch by hand. */
export default function SecretImport({ slug, repo, onClose }: SecretImportProps) {
  const router = useRouter();
  const [began] = useState(now);
  const [read, setRead] = useState<Loaded<ActionsImports> | null>(null);
  const [followed, follow] = useState<string | null>(null);

  const asked = useRef(0);

  async function reread(): Promise<Fault | null> {
    const turn = ++asked.current;
    const answer = await get<ActionsImports>(importsPath(slug, repo));
    // What was read before stays when one answer is lost, and when a newer question is out.
    if (turn === asked.current) setRead((was) => (answer.ok || !was?.ok ? answer : was));
    return answer.ok ? null : answer.error;
  }
  const latest = useRef(reread);
  latest.current = reread;
  useEffect(() => void latest.current(), []);
  useChanges(TOPICS, began, reread);

  const imports = read?.ok ? read.value.imports : [];
  const open = imports.find(({ state }) => state === "open");
  if (open && open.id !== followed) follow(open.id);
  const shown = imports.find(({ id }) => id === followed);
  const delivered = shown?.state === "delivered";
  // The list behind the dialog has the secrets now.
  useEffect(() => {
    if (delivered) router.refresh();
  }, [delivered, router]);

  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent className="max-w-xl">
        {delivered ? (
          <Result brought={shown} repo={repo} onClose={onClose} />
        ) : shown?.state === "open" ? (
          <Waiting slug={slug} repo={repo} open={shown} onChanged={() => void reread()} />
        ) : (
          <>
            <DialogHeader>
              <DialogTitle>Import the secrets of {repo} from GitHub Actions</DialogTitle>
              <DialogDescription>GitHub shows their values to nobody, only to a workflow run. So a run brings them here, once.</DialogDescription>
            </DialogHeader>
            {read ? (
              <Load of={read} what="the imports" needs={`It takes the access to set the secrets of ${repo}.`} inside onRetry={() => void reread()}>
                {(all) => <Start slug={slug} repo={repo} all={all} onOpened={() => void reread()} onClose={onClose} />}
              </Load>
            ) : (
              <div role="status" aria-label="Reading the imports" className="flex flex-col gap-3">
                <Skeleton className="h-4 w-64" />
                <Skeleton className="h-9" />
              </div>
            )}
          </>
        )}
      </DialogContent>
    </Dialog>
  );
}

/** A word of a shell, whatever is in it. */
const word = (text: string) => (/^[\w./@:-]+$/.test(text) ? text : `'${text.replaceAll("'", "'\\''")}'`);

function Start({ slug, repo, all, onOpened, onClose }: Pick<SecretImportProps, "slug" | "repo" | "onClose"> & { all: ActionsImports; onOpened: () => void }) {
  const { refused, imports } = all;
  const own = refused !== null && PRIVATE.includes(refused.reason);
  const last = imports.find(({ state }) => state === "delivered");
  const [byHand, setByHand] = useState(false);
  return (
    <>
      {refused ? <p className="text-warn">{sentence(refused.message)}</p> : null}
      {refused && !own ? null : (
        <>
          <div>
            <p className="mb-1.5">On a machine with the Sentinel CLI and gh, GitHub&apos;s own command, both signed in:</p>
            <Command>{`sentinel secret import-actions --tenant ${word(slug)} --repo ${word(repo)}${own ? " --runner LABEL" : ""}`}</Command>
            <p className="mt-1.5 text-xs text-muted-foreground">It starts the run, tells you which names came, and removes the run and its branch again. Add --environment NAME for the secrets of an environment, --replace to replace those that are here.</p>
          </div>
          {byHand ? (
            <ByHand slug={slug} repo={repo} own={own} onOpened={onOpened} />
          ) : (
            <Button className="self-start" onClick={() => setByHand(true)}>
              Do it by hand instead
            </Button>
          )}
        </>
      )}
      {last?.delivered ? (
        <p className="text-xs text-muted-foreground">
          Last time {count(last.delivered.names.length, "name")} came <Ago ms={last.delivered.at_ms} />, asked for by {last.opened_by}.
        </p>
      ) : null}
      <p className="text-xs text-muted-foreground">A value that is changed on GitHub later does not follow. Import it again.</p>
      {byHand ? null : (
        <DialogFooter>
          <Button onClick={onClose}>Close</Button>
        </DialogFooter>
      )}
    </>
  );
}

function ByHand({ slug, repo, own, onOpened }: { slug: string; repo: string; /** Only a runner of their own reaches this installation. */ own: boolean; onOpened: () => void }) {
  const { busy, send } = useChange();
  const [replace, setReplace] = useState(false);
  const { form, problems } = useForm(async (values): Promise<Problems | void> => {
    const { names, wrong } = importedNames(values.names ?? "");
    if (wrong !== null) return { names: wrong };
    const runner = values.runner?.trim() || null;
    if (own && !runner) return { runner: "Enter the label of a runner that reaches this Sentinel." };
    const result = await send("open", importsPath(slug, repo), { body: { names, environment: values.environment?.trim() || null, runner, replace } });
    if (!result.ok) return { form: why(result.error) };
    onOpened();
  });
  return (
    <form {...form} aria-label="Import by hand" className="flex flex-col gap-4">
      <Field label="Names" hint="As on GitHub, with commas between them. At most 200." error={problems.names}>
        {(wiring) => <Input {...wiring} name="names" autoComplete="off" autoCapitalize="characters" spellCheck={false} className="font-mono" />}
      </Field>
      <div className="grid items-start gap-4 sm:grid-cols-2">
        <Field label="Environment" hint="Of the repository on GitHub, if they are there.">
          {(wiring) => <Input {...wiring} name="environment" autoComplete="off" spellCheck={false} maxLength={255} />}
        </Field>
        <Field label="Runner" hint="Its label. Empty: GitHub's own." error={problems.runner}>
          {(wiring) => <Input {...wiring} name="runner" autoComplete="off" spellCheck={false} maxLength={256} />}
        </Field>
      </div>
      <label className="flex cursor-pointer items-start gap-2.5">
        <Checkbox className="mt-0.5" checked={replace} onChange={(event) => setReplace(event.target.checked)} />
        <span>
          Replace secrets that are here already
          <span className="block text-xs text-muted-foreground">Otherwise they stay as they are.</span>
        </span>
      </label>
      <FormProblem>{problems.form}</FormProblem>
      <DialogFooter>
        <BusyButton type="submit" variant="primary" busy={busy !== null}>
          {busy !== null ? "Making…" : "Make the workflow"}
        </BusyButton>
      </DialogFooter>
    </form>
  );
}

/** An open import: the file for it, and what there is to do. */
function Waiting({ slug, repo, open, onChanged }: { slug: string; repo: string; open: ActionsImport; onChanged: () => void }) {
  const { busy, send } = useChange();
  const [problem, setProblem] = useState<string | null>(null);
  const { branch, commit, workflow } = open;
  const { form, problems } = useForm(async (values): Promise<Problems | void> => {
    const sha = (values.commit ?? "").trim().toLowerCase();
    if (!/^[0-9a-f]{40}$/.test(sha)) return { commit: "Enter all 40 characters that git rev-parse HEAD printed." };
    const result = await send("commit", importsPath(slug, repo, open.id, "commit"), { method: "PUT", body: { sha } });
    if (!result.ok) return { commit: why(result.error) };
    onChanged();
  });
  async function end() {
    setProblem(null);
    const result = await send("end", importsPath(slug, repo, open.id), { method: "DELETE" });
    if (result.ok) onChanged();
    else setProblem(why(result.error));
  }
  return (
    <>
      <DialogHeader>
        <DialogTitle>Waiting for the run of {repo}</DialogTitle>
        <DialogDescription>
          Opened by {open.opened_by}, good for one run, ends <At ms={open.expires_ms} />. This window shows what came. If the command of the CLI opened it, there is nothing to do here.
        </DialogDescription>
      </DialogHeader>
      {workflow ? (
        <>
          <div>
            <p className="mb-1.5">1. In a clone of the repository, begin a branch of exactly this name with no files of the others, so that no other workflow runs:</p>
            <Command>{`git switch --orphan ${branch}`}</Command>
          </div>
          <div>
            <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
              <p className="min-w-0 wrap-anywhere">
                2. Save this as <code className="font-mono text-xs">{workflow.path}</code>:
              </p>
              <CopyButton text={workflow.text} size="sm">
                Copy the file
              </CopyButton>
            </div>
            <pre tabIndex={0} aria-label="The workflow" className="max-h-56 overflow-auto rounded-md border bg-well px-3 py-2.5 font-mono text-xs leading-5">
              {workflow.text}
            </pre>
          </div>
          <div>
            <p className="mb-1.5">3. Commit it, and do not push it yet:</p>
            <Command>{`git add ${workflow.path}\ngit commit -m "Bring secrets to Sentinel"\ngit rev-parse HEAD`}</Command>
          </div>
          {commit ? (
            <div>
              <p className="mb-1.5">
                4. Only the run of commit <code className="font-mono text-xs">{commit.slice(0, 12)}</code> is accepted. Push it, which starts the run:
              </p>
              <Command>{`git push origin ${branch}`}</Command>
            </div>
          ) : (
            <form {...form} aria-label="The commit" className="flex flex-col gap-3">
              <Field label="4. The commit, as the last command printed it" hint="Sentinel then accepts the run of this commit only. Without that, anybody who may push to the repository could send values of their own from the branch." error={problems.commit}>
                {(wiring) => <Input {...wiring} name="commit" autoComplete="off" spellCheck={false} maxLength={60} className="font-mono" />}
              </Field>
              <BusyButton type="submit" variant="primary" className="self-start" busy={busy === "commit"}>
                {busy === "commit" ? "Saving…" : "Continue"}
              </BusyButton>
            </form>
          )}
        </>
      ) : null}
      <FormProblem>{problem}</FormProblem>
      <DialogFooter>
        <BusyButton busy={busy === "end"} onClick={end}>
          {busy === "end" ? "Ending…" : "End this import"}
        </BusyButton>
      </DialogFooter>
    </>
  );
}

const TAKEN = ["stored", "replaced"];
const REFUSED = ["bad_value"];

function Result({ brought: { branch, delivered }, repo, onClose }: { brought: ActionsImport; repo: string; onClose: () => void }) {
  if (!delivered) return null;
  const { names, run } = delivered;
  const taken = names.filter(({ result }) => TAKEN.includes(result)).length;
  return (
    <>
      <DialogHeader>
        <DialogTitle>
          {taken} of {count(names.length, "secret")} stored in {repo}
        </DialogTitle>
        <DialogDescription>Brought by run {run} of GitHub Actions.</DialogDescription>
      </DialogHeader>
      <ul aria-label="What came" className="max-h-80 divide-y overflow-auto rounded-md border">
        {names.map(({ name, result, message }) => (
          <li key={name} className="flex items-start gap-2.5 px-3 py-2">
            <StateGlyph state={TAKEN.includes(result) ? "passed" : REFUSED.includes(result) ? "failed" : "skipped"} size={16} label="" className="mt-0.5" />
            <span className="min-w-0">
              <span className="block font-mono text-xs leading-5 wrap-anywhere">{name}</span>
              <span className="block text-xs text-muted-foreground">{sentence(message)}</span>
            </span>
          </li>
        ))}
      </ul>
      <div>
        <p className="mb-1.5 text-xs text-muted-foreground">If you put the file there by hand, remove the branch and the run now:</p>
        <Command>{`git push origin --delete ${branch}\ngh run delete ${run}`}</Command>
      </div>
      <DialogFooter>
        <Button variant="primary" onClick={onClose}>
          Done
        </Button>
      </DialogFooter>
    </>
  );
}
