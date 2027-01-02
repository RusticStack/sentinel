"use client";
import type { ReactNode } from "react";
import { useState } from "react";
import { explain, post } from "@/api/browser";
import type { Rerun, RunSummary } from "@/api/types";
import { BusyButton } from "@/components/form/busy-button";
import { toast } from "@/components/form/messages";
import { StateGlyph } from "@/components/state";
import { ListRow } from "@/components/table/list-row";
import { Ago, At, Elapsed } from "@/components/time/elapsed";
import { RunRow } from "@/features/feed/row";
import { titleOf } from "@/features/runs/names";
import { bytes, clock, count, duration, percent, refName, words } from "@/lib/format";
import { capital, inWords } from "@/lib/in-words";
import { organizationHref, platformHref, workerHref, workersHref } from "@/lib/places";
import { jobHref, repositoryHref, runHref } from "@/lib/routes";
import { standsWords, stateLabel } from "@/lib/states";
import { by } from "./by";
import type { Need } from "./needs";

export function NeedRow({ need, first, at, mayRun }: { need: Need; /** The one to begin with, whose failed jobs can be run again from here. */ first: boolean; /** When the queue was read. */ at: number; mayRun: string[] }) {
  if (need.kind === "failed" && need.run) return <RunRow run={need.run} mixed>{first && mayRun.includes(need.repository.tenant) ? <Again run={need.run} /> : null}</RunRow>;
  if (need.kind === "stuck" && need.known) return <RunRow run={need.known} mixed wait={waitOf(need.jobs)} />;
  const { mark, title, line, href, end } = lineOf(need, at);
  return <ListRow mark={<StateGlyph state={mark} label={mark === "warning" ? "Warning" : mark === "approval" ? "Waits for approval" : true} />} title={title} tip={title} line={line} href={href} end={end} />;
}

const waitOf = (jobs: { name: string; text: string }[]) => `${jobs.length > 1 ? `${count(jobs.length, "job")}, first ${jobs[0]!.name}` : jobs[0]!.name}: ${jobs[0]!.text}`;

interface Line {
  mark: string;
  title: string;
  line: ReactNode;
  href: ReturnType<typeof runHref | typeof jobHref>;
  end?: ReactNode;
}

function lineOf(need: Exclude<Need, { kind: "failed"; run: RunSummary }>, at: number): Line {
  switch (need.kind) {
    case "approval": {
      const { job, run, repository, ask, asked_ms } = need.of;
      return { mark: "approval", title: ask, line: `${repository.name} · #${run.number} · ${job.name} waits for your approval`, href: jobHref(run.id, job.id), end: <Ago ms={asked_ms} /> };
    }
    case "failed": {
      const { key, repository, branch, state, by } = need;
      const said = standsWords(state, by);
      return { mark: state, title: `${repository.tenant}/${repository.name}`, line: `${branch ?? "Its newest run"}${said.startsWith(":") ? said : `: ${stateLabel(state).toLowerCase()}${said}`}`, href: by ? runHref(by.run) : repositoryHref(key) };
    }
    case "stuck":
      return {
        mark: "queued",
        title: need.jobs[0]!.name,
        line: <span className="text-warn">{waitOf(need.jobs)}</span>,
        href: runHref(need.run),
        end: (
          <span>
            <Elapsed since={at - need.age_ms} />
            <span className="sr-only"> waiting</span>
          </span>
        ),
      };
    case "offline": {
      const { machines } = need;
      const [first] = machines;
      const one = machines.length === 1;
      return {
        mark: "warning",
        title: one ? `${first!.name} is offline` : `${capital(inWords(machines.length))} workers are offline`,
        line: one ? first!.last_seen_ms ? <>Last seen <Ago ms={first!.last_seen_ms} /></> : "Never seen" : `${machines.slice(0, 3).map(({ name }) => name).join(", ")}${machines.length > 3 ? ` and ${machines.length - 3} more` : ""}`,
        href: one ? workerHref(first!.id) : workersHref(),
      };
    }
    case "outdated":
      return { mark: "warning", title: `${capital(inWords(need.count))} ${need.count === 1 ? "worker runs" : "workers run"} another version than the controller`, line: "The page about workers has the command that updates them", href: workersHref() };
    case "release":
      return need.failed
        ? { mark: "warning", title: `The update to Sentinel ${need.version} failed`, line: "The version before runs again", href: platformHref("updates") }
        : { mark: "warning", title: `Sentinel ${need.version} can be installed`, line: need.able ? "What is new in it, and the button that installs it" : "What is new in it, and how this installation gets it", href: platformHref("updates") };
    case "storage": {
      const { organization, care } = need;
      return {
        mark: "warning",
        title: care.storage === "hard" ? `The storage of ${organization} is full` : `The storage of ${organization} is filling up`,
        line: `${bytes(care.used_bytes)}${care.quota_bytes ? ` of ${bytes(care.quota_bytes)}` : ""} used`,
        href: organizationHref(organization, "storage"),
        end: care.quota_bytes ? <span className="text-warn">{percent(care.used_bytes / care.quota_bytes)}</span> : null,
      };
    }
    case "unstarted": {
      const { id, repository } = need.of;
      const { subject, ref, reason, detail, next_attempt_ms, received_ms } = need.came;
      return {
        mark: "warning",
        title: subject ?? `${repository.tenant}/${repository.name}`,
        line: (
          <>
            {repository.name}
            {ref ? ` · ${refName(ref)}` : null} · {next_attempt_ms ? <>Tried again <At ms={next_attempt_ms} />: </> : "Started no run: "}
            {detail ?? words(reason ?? "")}
          </>
        ),
        href: repositoryHref(id),
        end: <Ago ms={received_ms} />,
      };
    }
    case "refused":
      return { mark: "warning", title: `GitHub refused ${count(need.count, "result")} of ${need.organization}`, line: "In the last 24 hours. A pull request may still show an older state", href: organizationHref(need.organization, "repositories") };
    case "slower": {
      const { id, repository, change_ms, usual_ms } = need.of;
      return {
        mark: "warning",
        title: `${repository.tenant}/${repository.name} got ${duration(change_ms)} slower`,
        line: `Usually ${clock(usual_ms)}, a week ago ${clock(usual_ms! - change_ms!)}`,
        href: repositoryHref(id, "insights"),
        end: <span className="text-warn">{by(change_ms!)}</span>,
      };
    }
  }
}

function Again({ run }: { run: RunSummary }) {
  const [busy, setBusy] = useState(false);
  async function again() {
    setBusy(true);
    const answer = await post<Rerun>(`/api/v1/runs/${run.id}/rerun`, { jobs: "failed" });
    setBusy(false);
    if (answer.ok) toast("done", `${count(answer.value.jobs.length, "job")} of “${titleOf(run)}” ${answer.value.jobs.length === 1 ? "runs" : "run"} again.`);
    else toast("failed", `Nothing was run again. ${explain(answer.error)}`);
  }
  return (
    <BusyButton size="sm" busy={busy} onClick={() => void again()} className="mt-2">
      Run failed jobs again
    </BusyButton>
  );
}
