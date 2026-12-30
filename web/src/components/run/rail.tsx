import { type ReactNode, useState } from "react";
import type { RunDetails } from "@/api/aggregate";
import type { Fault, Loaded } from "@/api/loaded";
import type { Artifact, Run, RunSummary } from "@/api/types";
import { StateGlyph } from "@/components/state";
import { axisFor } from "@/components/time/axis";
import { Ago } from "@/components/time/elapsed";
import { lanesOf } from "@/components/time/lanes";
import { RunShape } from "@/components/time/run-shape";
import { Button } from "@/components/ui/button";
import { ChevronRightIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { Skeleton } from "@/components/ui/skeleton";
import { cacheLines, unstoredText } from "@/features/runs/cache-lines";
import { branchOf, titleOf, tookOf, triggerOf } from "@/features/runs/names";
import { causeOf, nameOf } from "@/features/runs/said";
import { sourceOf } from "@/features/runs/web-page";
import { bytes, clock, count, shortSha, words } from "@/lib/format";
import { jobHref, runHref } from "@/lib/routes";
import { stateLabel } from "@/lib/states";
import { CopyButton } from "./copy-button";
import { Outside } from "./outside";
import { Fact, Section } from "./section";

const LIST = "px-(--gutter) pb-3";
const RECENT = 5;
/** Attempts of all jobs together. Each job's own are in its head. */
const EARLIER = 8;

/** What the summary says below the timeline: the change, its caches, what it stored, and its neighbours. */
export function Rail({ run, details, failed, finished, onRetry, onOpen }: { run: Run; details: RunDetails | null; /** None of the details could be read. */ failed: Fault | null; finished: boolean; onRetry: () => void; onOpen: (artifact: Artifact) => void }) {
  const branch = branchOf(run);
  const trigger = triggerOf(run);
  const source = sourceOf(run);
  const caches = details ? cacheLines(details.caches.flatMap(({ part }) => (part.ok ? [part.value] : []))) : [];
  const unread = details?.caches.find(({ part }) => !part.ok);
  return (
    <aside aria-label="About this run" className="grid min-w-0 gap-px border-y bg-border md:grid-cols-2 [&>section]:bg-background md:[&>section:last-child:nth-child(odd)]:col-span-2">
      <Section id="change" title="Change">
        <dl className={LIST}>
          {run.author ? <Fact label="Author">{run.author}</Fact> : null}
          {branch ? (
            <Fact label="Branch">
              <span className="font-mono"><Outside href={source.branch}>{branch}</Outside></span>
            </Fact>
          ) : null}
          <Fact label="Commit">
            <span className="font-mono"><Outside href={source.commit}>{shortSha(run.sha)}</Outside></span>
            <CopyButton variant="ghost" size="sm" text={run.sha} className="-my-1.5 -mr-1.5 ml-1 h-6! px-1.5! text-xs font-normal!">
              Copy<span className="sr-only"> the commit</span>
            </CopyButton>
          </Fact>
          {trigger ? <Fact label="Trigger"><Outside href={source.pull}>{trigger}</Outside></Fact> : null}
          {run.actor ? <Fact label="Started by">{nameOf(run.actor)}</Fact> : null}
          <Fact label="Started">
            <Ago ms={run.created_ms} />
          </Fact>
        </dl>
      </Section>
      {failed ? (
        <Section id="details" title="Caches and artifacts">
          <Unread what="the caches, the artifacts and the runs beside this one" fault={failed} onRetry={onRetry} />
        </Section>
      ) : !details ? (
        ["Caches", "Artifacts", "Recent runs"].map((title) => (
          <Section key={title} id={title.toLowerCase().replace(" ", "-")} title={title}>
            <div className={LIST}>
              {[60, 45].map((width) => (
                <div key={width} className="flex h-7 items-center justify-between">
                  <span style={{ width: `${width}%` }}>
                    <Skeleton className="h-2.5" />
                  </span>
                  <Skeleton className="h-2.5 w-12" />
                </div>
              ))}
            </div>
          </Section>
        ))
      ) : (
        <>
          {caches.length || unread ? (
            <Section id="caches" title="Caches">
              <ul className={LIST}>
                {caches.map(({ name, jobs, missed, bytes: size, why, unstored }) => (
                  <li key={name} className="flex min-h-7 flex-wrap items-center gap-x-2 text-xs">
                    <StateGlyph state={missed || unstored ? "warning" : "passed"} size={12} />
                    <span className="min-w-0 flex-1 truncate font-mono" title={name}>
                      {name}
                    </span>
                    {missed ? (
                      <span className="shrink-0 text-warn" title={why ? `Why: ${words(why)}` : undefined}>
                        {jobs === 1 ? "Missed" : `Missed in ${missed} of ${jobs} jobs`}
                      </span>
                    ) : (
                      <span className="shrink-0 text-muted-foreground">{size === null ? "Restored" : `${bytes(size)} restored`}</span>
                    )}
                    {unstored ? (
                      <p className="basis-full pb-1.5 pl-5 text-muted-foreground">
                        Not stored: {unstoredText(unstored)}. The next job starts {missed ? "without it" : "with the one from before"}.{unstored === "too_slow" ? " The worker tries again after 6 hours." : ""}
                      </p>
                    ) : null}
                  </li>
                ))}
              </ul>
              {unread && !unread.part.ok ? <Unread what={caches.length ? "some of the caches" : "the caches"} fault={unread.part.error} onRetry={onRetry} /> : null}
            </Section>
          ) : null}
          <Earlier run={run} />
          <Artifacts artifacts={details.artifacts} finished={finished} onRetry={onRetry} onOpen={onOpen} />
          <Recent run={run} recent={details.recent} onRetry={onRetry} />
        </>
      )}
    </aside>
  );
}

function Unread({ what, fault, onRetry }: { what: string; fault: Fault; onRetry: () => void }) {
  return (
    <div className={`${LIST} text-xs`}>
      <p>
        <span className="font-medium">Could not read {what}.</span> <span className="text-muted-foreground">{fault.message}</span>
      </p>
      {fault.status === 403 ? null : (
        <Button size="sm" className="mt-2" onClick={onRetry}>
          Try again
        </Button>
      )}
    </div>
  );
}

function Earlier({ run }: { run: Run }) {
  const all = run.jobs.flatMap((job) => job.earlier.map((before) => ({ job, before }))).sort((a, b) => b.before.finished_ms - a.before.finished_ms);
  if (!all.length) return null;
  return (
    <Section id="earlier" title="Earlier attempts">
      <ul className="pb-3">
        {all.slice(0, EARLIER).map(({ job, before: { attempt, number, state, finished_ms, ...before } }) => {
          const cause = causeOf(before, number);
          return (
            <li key={attempt}>
              <Link href={jobHref(run.id, job.id, { attempt })} className="flex min-h-8 items-center gap-2.5 px-(--gutter) text-xs -outline-offset-2! transition-colors hover:bg-muted pointer-coarse:min-h-11">
                <StateGlyph state={state} size={12} label />
                <span className="min-w-0 flex-1 truncate" title={job.name}>
                  {job.name}, attempt {number}
                  {cause ? <span className="text-muted-foreground">, {cause}</span> : null}
                </span>
                <span className="shrink-0 text-muted-foreground">
                  <Ago ms={finished_ms} />
                </span>
              </Link>
            </li>
          );
        })}
      </ul>
      {all.length > EARLIER ? <p className={`${LIST} text-xs text-muted-foreground`}>And {all.length - EARLIER} more. The head of each job lists its own.</p> : null}
    </Section>
  );
}

function Artifacts({ artifacts, finished, onRetry, onOpen }: { artifacts: RunDetails["artifacts"]; finished: boolean; onRetry: () => void; onOpen: (artifact: Artifact) => void }) {
  let body: ReactNode;
  if (!artifacts.ok) body = <Unread what="the artifacts" fault={artifacts.error} onRetry={onRetry} />;
  else if (!artifacts.value.artifacts.length) body = <p className={`${LIST} text-xs text-muted-foreground`}>{finished ? "This run stored none." : "None yet. They appear when their job finishes."}</p>;
  else
    body = (
      <ul className="pb-3">
        {artifacts.value.artifacts.map((artifact) => (
          <li key={artifact.id}>
            {artifact.state === "captured" ? (
              <button type="button" onClick={() => onOpen(artifact)} aria-haspopup="dialog" className="group flex min-h-7 w-full items-center gap-2 px-(--gutter) text-left text-xs -outline-offset-2! transition-colors hover:bg-muted pointer-coarse:min-h-10">
                <span className="min-w-0 flex-1 truncate font-mono" title={artifact.name}>
                  {artifact.name}
                </span>
                <span className="shrink-0 text-muted-foreground">
                  {count(artifact.entries, "file")}, {bytes(artifact.bytes)}
                </span>
                <ChevronRightIcon className="-mr-1 size-3.5 text-faint transition-colors group-hover:text-foreground" />
              </button>
            ) : (
              <div className="flex min-h-7 flex-wrap items-center gap-x-2 px-(--gutter) py-1 text-xs">
                <span className="mr-auto max-w-full truncate font-mono text-muted-foreground" title={artifact.name}>
                  {artifact.name}
                </span>
                <span className={artifact.failure ? "shrink-0 text-warn" : "shrink-0 text-muted-foreground"}>{artifact.failure ? `Not kept: ${words(artifact.failure)}` : words(artifact.state)}</span>
              </div>
            )}
          </li>
        ))}
      </ul>
    );
  return (
    <Section id="artifacts" title="Artifacts">
      {body}
    </Section>
  );
}

function Recent({ run, recent, onRetry }: { run: Run; recent: Loaded<{ runs: RunSummary[] }>; onRetry: () => void }) {
  const others = recent.ok ? recent.value.runs.filter(({ id }) => id !== run.id).slice(0, RECENT) : [];
  if (recent.ok && !others.length) return null;
  const of = run.pr !== null ? `#${run.pr}` : (branchOf(run) ?? run.repository.name);
  const { axis } = axisFor(others.map((each) => tookOf(each) ?? each.usual_ms ?? 0), { cover: 0.9 });
  return (
    <Section id="recent" title={`Recent runs of ${of}`} className="[&_h2]:min-w-0 [&_h2]:shrink [&_h2]:truncate">
      {recent.ok ? (
        <ul className="pb-3">
          {others.map((each) => {
            const live = each.finished_ms === null;
            return (
              <li key={each.id}>
                <Link href={runHref(each.id)} className="grid min-h-8 grid-cols-[12px_minmax(0,1fr)_4.5rem_2.75rem] items-center gap-2.5 px-(--gutter) text-xs -outline-offset-2! transition-colors hover:bg-muted pointer-coarse:min-h-11">
                  <StateGlyph state={each.state} size={12} />
                  <span className="truncate" title={titleOf(each)}>
                    <span className="sr-only">{stateLabel(each.state)}: </span>
                    {/* Of one pull request they all have the same name. */}
                    {titleOf(each) === titleOf(run) ? (
                      <>
                        <span className="font-mono">{shortSha(each.sha)}</span> <span className="text-muted-foreground"><Ago ms={each.created_ms} /></span>
                      </>
                    ) : (
                      titleOf(each)
                    )}
                  </span>
                  <RunShape lanes={lanesOf(each.jobs ?? [])} axis={axis} usual={null} since={live ? each.queued_ms : null} size="sm" />
                  <span className="text-right text-muted-foreground">{live ? "" : clock(tookOf(each))}</span>
                </Link>
              </li>
            );
          })}
        </ul>
      ) : (
        <Unread what="them" fault={recent.error} onRetry={onRetry} />
      )}
    </Section>
  );
}
