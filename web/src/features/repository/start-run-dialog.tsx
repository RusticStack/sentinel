"use client";
import { useRouter } from "next/navigation";
import { type ReactNode, useEffect, useState } from "react";
import { change, get } from "@/api/browser";
import type { Loaded } from "@/api/loaded";
import type { Run, RunInput, Startable } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { Field, type Wiring } from "@/components/form/field";
import { FormProblem } from "@/components/form/form-problem";
import { why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { NativeSelect } from "@/components/ui/native-select";
import { Skeleton } from "@/components/ui/skeleton";
import { FilterButton } from "@/features/feed/filter-button";
import { shortSha } from "@/lib/format";
import { runHref } from "@/lib/routes";
import { boundOf, initialOf, nothingToStart, pipelineName, refusedInput, startable, startPath, valueOf } from "./start";

const newKey = () => `web-${crypto.randomUUID()}`;

/** The form is the one the pipeline declares at the commit that is shown, and that commit is what runs. */
export default function StartRunDialog({ slug, name, onClose }: { slug: string; name: string; onClose: () => void }) {
  const router = useRouter();
  const base = startPath(slug, name);
  const [branch, setBranch] = useState<string | undefined>();
  const [read, setRead] = useState<{ of: string | undefined; answer: Loaded<Startable> } | null>(null);
  /** The last answer that held: its branches stay to choose from while another is read, or could not be. */
  const [held, setHeld] = useState<Startable | null>(null);
  const [picked, setPicked] = useState("");
  // Only what somebody changed, so that it survives another branch and a default of that branch does not get lost.
  const [typed, setTyped] = useState<Record<string, string>>({});
  // A repeated press after a lost answer finds the run that the first one made.
  const [key, setKey] = useState(newKey);
  useEffect(() => {
    const stop = new AbortController();
    get<Startable>(`${base}/start${branch === undefined ? "" : `?branch=${encodeURIComponent(branch)}`}`, stop.signal).then(
      (answer) => {
        setRead({ of: branch, answer });
        if (answer.ok) setHeld(answer.value);
      },
      () => {},
    );
    return () => stop.abort();
  }, [base, branch]);

  const reading = read === null || read.of !== branch;
  const refused = !reading && !read.answer.ok ? read.answer.error : null;
  const found = refused ? null : held;
  const pipelines = found?.pipelines.filter(startable) ?? [];
  const pipeline = pipelines.find((each) => (each.name ?? "") === picked) ?? pipelines[0];
  const nothing = found && nothingToStart(found);
  const textOf = (input: RunInput) => {
    const text = typed[input.name];
    return text === undefined || (input.type === "choice" && !input.values.includes(text)) ? initialOf(input) : text;
  };

  const { form, busy, problems, setProblems } = useForm(async (): Promise<Problems | void> => {
    if (reading || !found?.source || !pipeline) return;
    const inputs: Record<string, string | number | boolean> = {};
    const wrong: Problems = {};
    for (const input of pipeline.inputs) {
      const judged = valueOf(input, textOf(input));
      if ("problem" in judged) wrong[`input-${input.name}`] = judged.problem;
      else inputs[input.name] = judged.value;
    }
    if (Object.keys(wrong).length) return wrong;
    const result = await change<Run>(`${base}/runs`, { body: { pipeline: found.pipeline, source: found.source, ...(pipeline.name === null ? null : { name: pipeline.name }), inputs }, headers: { "idempotency-key": key } });
    if (!result.ok) {
      // It is told to somebody who then changes something, and that is another request.
      if (result.error.status !== 0) setKey(newKey());
      return result.error.status === 400 ? refusedInput(result.error.message, pipeline.inputs) : { form: why(result.error) };
    }
    router.push(runHref(result.value.id));
    // The run's page is on its way; this one stays busy until it is there.
    await new Promise(() => {});
  });
  const put = (input: RunInput, text: string) => {
    setTyped({ ...typed, [input.name]: text });
    setProblems({});
  };

  return (
    <Dialog open onOpenChange={(open) => open || onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>Start a run of {name}</DialogTitle>
          <DialogDescription>It runs the newest commit of the branch, with the pipeline as it is there.</DialogDescription>
        </DialogHeader>
        <form {...form} className="flex flex-col gap-4">
          {held ? (
            <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1">
              <FilterButton name="Branch" shown={branch ?? held.branch ?? undefined} chosen={branch ?? held.branch ?? undefined} choices={held.branches.map((value) => ({ value, label: value }))} free={held.more_branches} onChoose={(next) => next && setBranch(next)} />
              <span role="status" className="text-xs text-muted-foreground">
                {reading ? "Reading…" : found?.source ? <code>{shortSha(found.source.sha)}</code> : null}
              </span>
            </div>
          ) : refused ? null : (
            <div role="status" className="flex flex-col gap-4">
              <span className="sr-only">Reading the branches</span>
              <Skeleton className="h-8 w-40" />
              <Skeleton className="h-14 w-full" />
            </div>
          )}
          {refused ? <p role="alert">{refused.status === 403 || refused.status === 404 ? "You may see this repository and not start runs in it. An administrator of the organization can allow it." : why(refused)}</p> : null}
          {nothing ? <p className="break-words"><Words>{nothing}</Words></p> : null}
          {pipeline ? (
            <>
              {pipelines.length > 1 ? (
                <Field label="Pipeline" hint={`Its jobs: ${jobsOf(pipeline.jobs)}.`}>
                  {(wiring) => (
                    <NativeSelect {...wiring} name="pipeline" value={pipeline.name ?? ""} onChange={(event) => setPicked(event.target.value)} className="w-full">
                      {pipelines.map((each) => (
                        <option key={each.name ?? ""} value={each.name ?? ""}>
                          {pipelineName(each)}
                        </option>
                      ))}
                    </NativeSelect>
                  )}
                </Field>
              ) : (
                <p className="break-words">
                  <span className="font-medium">{pipelineName(pipeline)}</span> <span className="text-muted-foreground">runs {jobsOf(pipeline.jobs)}.</span>
                </p>
              )}
              {pipeline.inputs.map((input) =>
                input.type === "boolean" ? (
                  <label key={input.name} className="flex cursor-pointer items-start gap-2.5">
                    <Checkbox name={`input-${input.name}`} checked={textOf(input) === "true"} onChange={(event) => put(input, String(event.target.checked))} className="mt-0.5" />
                    <span className="min-w-0 break-words">
                      {input.name}
                      {input.description ? <span className="block text-xs text-muted-foreground">{input.description}</span> : null}
                    </span>
                  </label>
                ) : (
                  <Field key={input.name} label={input.name} hint={hintOf(input)} error={problems[`input-${input.name}`]}>
                    {(wiring) => <Control input={input} wiring={wiring} text={textOf(input)} onChange={(text) => put(input, text)} />}
                  </Field>
                ),
              )}
            </>
          ) : null}
          <FormProblem>{problems.form}</FormProblem>
          <DialogFooter>
            <Button onClick={onClose}>{pipeline ? "Cancel" : "Close"}</Button>
            {pipeline ? (
              <BusyButton type="submit" variant="primary" busy={busy} disabled={reading}>
                {busy ? "Starting…" : "Start the run"}
              </BusyButton>
            ) : null}
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

const hintOf = (input: RunInput) => [input.description?.replace(/([^.!?])$/, boundOf(input) ? "$1." : "$1"), boundOf(input)].filter(Boolean).join(" ") || undefined;
const jobsOf = (jobs: string[]) => (jobs.length > 6 ? `${jobs.slice(0, 5).join(", ")} and ${jobs.length - 5} more jobs` : jobs.join(", "));

function Control({ input, wiring, text, onChange }: { input: Exclude<RunInput, { type: "boolean" }>; wiring: Wiring; text: string; onChange: (text: string) => void }) {
  const about = { ...wiring, name: `input-${input.name}`, value: text, onChange: (event: { target: { value: string } }) => onChange(event.target.value) };
  if (input.type === "integer") return <Input {...about} type="number" inputMode={input.min < 0 ? undefined : "numeric"} min={input.min} max={input.max} step={1} required={input.default === null} />;
  if (input.type === "string") return <Input {...about} maxLength={input.max_length} autoComplete="off" spellCheck={false} required={input.default === null} />;
  return (
    <NativeSelect {...about} className="w-full" required>
      {input.default === null ? (
        <option value="" disabled>
          Choose one
        </option>
      ) : null}
      {input.values.map((value) => (
        <option key={value}>{value}</option>
      ))}
    </NativeSelect>
  );
}

/** Text with `code` in it. */
const Words = ({ children }: { children: string }): ReactNode => children.split("`").map((part, i) => (i % 2 ? <code key={i}>{part}</code> : part));
