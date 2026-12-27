"use client";
import { type ReactNode, useState } from "react";
import { change } from "@/api/browser";
import type { Fault } from "@/api/loaded";
import type { LabelChange, LabelPullRequest, Workflow, WorkflowJob, Workflows } from "@/api/sources";
import { BusyButton } from "@/components/form/busy-button";
import { FormProblem } from "@/components/form/form-problem";
import { useChange, why } from "@/components/form/use-change";
import { type Column, DataTable } from "@/components/table/data-table";
import { Checkbox } from "@/components/ui/checkbox";
import { CheckIcon, TriangleAlertIcon } from "@/components/ui/icons";
import { count, shortSha } from "@/lib/format";
import { permissions, staysBecause } from "./runner-words";

type Row = WorkflowJob & { key: string; workflow: string };
type Read = Extract<Workflow, { jobs: WorkflowJob[] }>;

function refusal(fault: Fault): string {
  const { reason, missing } = fault.details ?? {};
  if (Array.isArray(missing)) return `The GitHub App lacks permissions: ${permissions(missing.map(String))}. Grant them on GitHub, or change the labels by hand.`;
  return (
    {
      runner_mode_off: "Turn the runners on first: a moved job would wait for ever.",
      public: "GitHub does not call this repository private, so its jobs are never served.",
      stale: "The workflows changed since this list was read. It is read again now: look it over, then repeat this.",
      no_change: "Every job you chose is here already.",
      branch_changed: "Somebody else has committed to the branch sentinel/runner-labels, so it was left alone. Merge or delete it on GitHub first.",
      not_configured: "The controller has no GitHub App in force.",
    }[String(reason)] ?? why(fault)
  );
}

/** The jobs of a repository's workflows, which of them can move, and the pull request that moves those chosen. */
export function MoveJobs({ slug, repo, of }: { slug: string; repo: string; of: Workflows }) {
  const { busy, send } = useChange();
  const files = of.workflows.filter((each): each is Read => "jobs" in each);
  const rows: Row[] = files.flatMap(({ path, jobs }) => jobs.map((job) => ({ ...job, workflow: path, key: `${path} ${job.job}` })));
  const movable = rows.filter(({ standing }) => standing === "movable");
  const [chosen, setChosen] = useState(() => new Set(movable.filter(({ delivers }) => !delivers.length).map(({ key }) => key)));
  const [shown, setShown] = useState<LabelChange | null>(null);
  const [reading, setReading] = useState(false);
  const [problem, setProblem] = useState<string | null>(null);
  const [opened, setOpened] = useState<LabelPullRequest["pull_request"] | null>(null);
  const path = `/api/v1/tenants/${encodeURIComponent(slug)}/repos/${encodeURIComponent(repo)}/workflows`;
  const body = { commit: of.commit, jobs: movable.filter(({ key }) => chosen.has(key)).map(({ workflow, job }) => ({ workflow, job })) };

  function toggle(key: string) {
    const next = new Set(chosen);
    if (!next.delete(key)) next.add(key);
    setChosen(next);
    // A change on show must be the one that is sent.
    setShown(null);
    setProblem(null);
  }

  async function preview() {
    if (shown) return setShown(null);
    setReading(true);
    setProblem(null);
    const result = await change<LabelChange>(`${path}/preview`, { body });
    setReading(false);
    if (result.ok) setShown(result.value);
    else setProblem(refusal(result.error));
  }

  async function open() {
    setProblem(null);
    const result = await send<LabelPullRequest>("open", `${path}/pull-request`, { body });
    if (result.ok) {
      setShown(result.value);
      setOpened(result.value.pull_request);
    } else setProblem(refusal(result.error));
  }

  const columns: Column<Row>[] = [
    {
      head: "Job",
      width: "md:w-[26%]",
      cell: ({ job, name, standing, key }) => (
        <label htmlFor={standing === "movable" ? `move ${key}` : undefined} title={name ?? job} className={`truncate ${standing === "movable" ? "cursor-pointer" : "text-muted-foreground"}`}>
          {name ?? job}
        </label>
      ),
    },
    {
      head: "Runs on",
      width: "md:w-[22%]",
      cell: ({ runs_on, group }) => {
        const label = group ? `group ${group}` : runs_on.join(", ");
        return (
          <code title={label} className="block truncate font-mono text-xs">
            {label || "not said"}
          </code>
        );
      },
    },
    {
      head: "Would run on",
      flows: true,
      cell: ({ standing, to, blocked, delivers }) =>
        standing === "sentinel" ? (
          "Runs here already"
        ) : blocked ? (
          <span className="text-faint">{staysBecause(blocked)}</span>
        ) : (
          <>
            <code className="font-mono text-xs break-words text-foreground">{to!.label}</code>
            {to!.microvm ? <span className="block text-xs max-md:inline"> In a microVM, because it needs Docker.</span> : null}
            {to!.change ? <span className="block text-xs max-md:inline"> {sentenceOf(to!.change)}</span> : null}
            {delivers.length ? (
              <span className="block text-xs text-warn max-md:inline">
                {" "}
                Seems to publish or deploy: <Quoted>{delivers.join(", ")}</Quoted>. Its credentials would be on your worker.
              </span>
            ) : null}
          </>
        ),
    },
  ];

  return (
    <>
      {of.private ? null : (
        <p className="flex items-start gap-2.5 border-t bg-warn-tint px-(--gutter) py-3">
          <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warn" />
          GitHub does not call {repo} private, so none of its jobs would be served.
        </p>
      )}
      {rows.length ? (
        <DataTable
          label={`Jobs of the workflows of ${repo}`}
          columns={columns}
          groups={files.filter(({ jobs }) => jobs.length).map(({ path, name, events }) => ({ key: path, head: name ?? path, note: `${name ? `${path.replace(".github/workflows/", "")}, ` : ""}on ${events.map((each) => each.replaceAll("_", " ")).join(", ")}`, rows: rows.filter(({ workflow }) => workflow === path) }))}
          rowKey={({ key }) => key}
          mark={({ key, standing, job }) =>
            standing === "movable" && of.private ? <Checkbox id={`move ${key}`} aria-label={`Move ${job}`} checked={chosen.has(key)} onChange={() => toggle(key)} /> : standing === "sentinel" ? <CheckIcon className="text-pass" /> : <span className="size-4 shrink-0" />
          }
        />
      ) : (
        <p className="border-t px-(--gutter) py-4 text-muted-foreground">{repo} has no workflow with a job on its default branch.</p>
      )}
      {of.workflows.map((each) =>
        "error" in each ? (
          <p key={each.path} className="flex items-start gap-2.5 border-b px-(--gutter) py-2.5 text-muted-foreground">
            <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warn" />
            <span className="min-w-0 break-words">
              <code className="font-mono text-xs text-foreground">{each.path.replace(".github/workflows/", "")}</code> could not be read: {each.error}
            </span>
          </p>
        ) : null,
      )}
      {movable.length && of.private ? (
        <div className="flex flex-col gap-3 px-(--gutter) py-4">
          <p className="text-muted-foreground">
            {body.jobs.length ? `${count(body.jobs.length, "job")} of ${movable.length} that can move.` : "Choose the jobs to move."} Read at commit <code className="font-mono text-xs">{shortSha(of.commit)}</code> of {of.default_branch}.
          </p>
          {shown?.workflows.map((each) => <Diff key={each.path} {...each} />)}
          <FormProblem>{problem}</FormProblem>
          <div role="status" className="empty:hidden">
            {opened ? (
              <p>
                <a href={opened.url} className="font-medium underline decoration-line-strong">
                  Pull request #{opened.number}
                </a>{" "}
                {opened.state === "opened" ? "is open" : "now has exactly these jobs"}. The jobs move once it is merged.
              </p>
            ) : null}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <BusyButton variant="primary" busy={busy === "open"} disabled={!body.jobs.length} onClick={open}>
              {busy === "open" ? "Opening…" : opened ? "Update the pull request" : "Open a pull request"}
            </BusyButton>
            <BusyButton busy={reading} disabled={!body.jobs.length} aria-expanded={shown !== null} onClick={preview}>
              {reading ? "Reading…" : shown ? "Hide the change" : "Show the change"}
            </BusyButton>
          </div>
        </div>
      ) : null}
    </>
  );
}

const sentenceOf = (text: string) => <Quoted>{`${text.charAt(0).toUpperCase()}${text.slice(1)}.`}</Quoted>;

/** The analyzer quotes names of the workflow in backticks. */
const Quoted = ({ children }: { children: string }): ReactNode =>
  children.split("`").map((part, at) =>
    at % 2 ? (
      <code key={at} className="font-mono">
        {part}
      </code>
    ) : (
      part
    ),
  );

const Diff = ({ path, diff }: { path: string; diff: string }) => (
  <figure className="overflow-hidden rounded-md border">
    <figcaption className="border-b bg-well px-3 py-1.5 font-mono text-xs">{path}</figcaption>
    <pre tabIndex={0} role="region" aria-label={`Change of ${path}`} className="overflow-x-auto py-1.5 font-mono text-xs leading-5">
      {diff
        .replace(/\n$/, "")
        .split("\n")
        .filter((line) => !line.startsWith("--- ") && !line.startsWith("+++ "))
        .map((line, at) => (
          <span key={at} className={`block w-max min-w-full px-3 ${line.startsWith("+") ? "bg-pass-tint" : line.startsWith("-") ? "bg-fail-tint" : line.startsWith("@@") ? "text-faint" : "text-muted-foreground"}`}>
            {line || " "}
          </span>
        ))}
    </pre>
  </figure>
);
