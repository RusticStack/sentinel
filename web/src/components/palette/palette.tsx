"use client";
import type { Route } from "next";
import { useRouter } from "next/navigation";
import { createCommandController } from "@ui-sdk/react/command";
import { type ReactNode, useEffect, useMemo, useRef, useState } from "react";
import { get, post } from "@/api/browser";
import type { Rerun, RunPage, RunSummary } from "@/api/types";
import type { Workers } from "@/api/work";
import { going } from "@/components/shell/going";
import { pageKeys } from "@/components/shell/keys";
import { inScope } from "@/components/shell/standing";
import { StateGlyph } from "@/components/state";
import { axisFor } from "@/components/time/axis";
import { lanesOf } from "@/components/time/lanes";
import { RunShape } from "@/components/time/run-shape";
import { Command, CommandEmpty, CommandGroup, CommandInput, CommandItem, CommandList } from "@/components/ui/command";
import { Dialog, DialogContent, DialogTitle } from "@/components/ui/dialog";
import { ArrowRightIcon, FileTextIcon, FolderGit2Icon, RotateCcwIcon, ServerIcon, SettingsIcon, ShieldIcon } from "@/components/ui/icons";
import { Kbd } from "@/components/ui/kbd";
import { Skeleton } from "@/components/ui/skeleton";
import { errorHref, isUnderWay, refOf } from "@/features/feed/describe";
import { titleOf, tookOf } from "@/features/runs/names";
import { Origin } from "@/features/feed/origin";
import { byNumber, isMatch, searchOf } from "@/features/feed/query";
import { readRuns } from "@/features/feed/read";
import { type Known, knownRepositories } from "@/features/feed/repositories";
import { RunMark, RunTime } from "@/features/feed/row";
import { count, refName } from "@/lib/format";
import type { Place } from "@/lib/nav";
import { organizationHref, platformHref, workerHref } from "@/lib/places";
import { repositoryHref, runHref } from "@/lib/routes";
import { toast } from "@/components/form/messages";

const NEWEST = 7;
const LOADED = 50;
const ASK_MS = 150;
/** Opened twice in a row, it shows what it had. */
const FRESH_MS = 10_000;

const ORGANIZATION = [
  ["", "Overview"],
  ["repositories", "Repositories"],
  ["members", "Members"],
  ["invitations", "Invitations"],
  ["service-accounts", "Service accounts"],
  ["secrets", "Secrets"],
  ["storage", "Storage"],
  ["runner", "Runners for GitHub Actions"],
  ["activity", "Activity"],
] as const;
const PLATFORM = [
  ["", "Organizations"],
  ["applications", "Applications"],
  ["registration", "Registration"],
  ["pools", "Pools"],
  ["storage", "Storage and backups"],
  ["audit", "Audit"],
] as const;

interface Loaded {
  at: number;
  /** Whether the names of repositories and workers are in it. */
  whole: boolean;
  runs: RunSummary[];
  /** The reader's newest run that failed. */
  mine: RunSummary | null;
  repositories: Known[];
  workers: { id: string; name: string; arch: string; connected: boolean }[];
}

let kept: { of: string; value: Loaded } | null = null;

/** The runs first, which it opens with. All names of hundreds of repositories take longer, and are only found by typing. */
async function load(tenant: string | null, slugs: string[], began: (value: Loaded) => void): Promise<Loaded> {
  const names = Promise.all([knownRepositories(), Promise.all(slugs.map((slug) => get<Workers>(`/api/v1/workers?tenant=${encodeURIComponent(slug)}`)))]);
  const [runs, mine] = await Promise.all([readRuns(get, {}, tenant), get<RunPage>(inScope("/api/v1/runs?mine=1&state=failed&limit=1&include=jobs,failure", tenant))]);
  const newest = mine.ok ? mine.value.runs[0] : undefined;
  const first: Loaded = { at: Date.now(), whole: false, runs: runs.ok ? runs.value.runs : [], mine: newest?.failure ? newest : null, repositories: [], workers: [] };
  began(first);
  const [repositories, workers] = await names;
  return {
    ...first,
    at: Date.now(),
    whole: true,
    repositories,
    workers: [...new Map(workers.flatMap((answer) => (answer.ok ? answer.value.pools.flatMap((pool) => pool.workers) : [])).map(({ id, name, arch, connected }) => [id, { id, name, arch, connected }])).values()],
  };
}

export default function Palette({ open, onClose, places, tenant, slugs }: { open: boolean; onClose: () => void; places: Place[]; tenant: string | null; slugs: string[] }) {
  return (
    <Dialog open={open} onOpenChange={(next) => next || onClose()}>
      {/* Stopped with the closing: UI SDK waits for what moves before it takes a dialog away, and a bar that just came moves for minutes. */}
      <DialogContent data-stale={open ? undefined : ""} closeButton={false} className="mt-[max(1rem,min(14vh,8rem))]! mb-auto! max-w-[640px]! gap-0! overflow-hidden! p-0! max-sm:mt-2! max-sm:w-[calc(100%-1rem)]!">
        <DialogTitle className="sr-only">Jump to</DialogTitle>
        <Search onClose={onClose} places={places} tenant={tenant} slugs={slugs} />
      </DialogContent>
    </Dialog>
  );
}

function Search({ onClose, places, tenant, slugs }: { onClose: () => void; places: Place[]; tenant: string | null; slugs: string[] }) {
  const router = useRouter();
  const of = tenant ?? "";
  const [loaded, setLoaded] = useState<Loaded | null>(kept?.of === of ? kept.value : null);
  const [query, setQuery] = useState("");
  const [asked, setAsked] = useState<RunSummary[]>([]);
  const at = useRef<string | null>(null);
  const actions = useRef(new Map<string, () => void>());
  /** The keys of the page as they were when this opened. */
  const [page] = useState(() => [...pageKeys].filter(([, { label, action }]) => label && action));
  const slugList = slugs.join(" ");
  const [command] = useState(createCommandController);
  const moved = useRef(false);

  useEffect(() => {
    if (kept?.of === of && Date.now() - kept.value.at < FRESH_MS) return;
    let gone = false;
    // What it had last time stays until all of the new is there.
    const began = (value: Loaded) => gone || setLoaded((before) => (before?.whole ? before : value));
    void load(tenant, slugList ? slugList.split(" ") : [], began).then((value) => {
      kept = { of, value };
      if (!gone) setLoaded(value);
    });
    return () => {
      gone = true;
    };
  }, [of, tenant, slugList]);

  const text = query.trim();
  useEffect(() => {
    // The controller finds a number, an address, a commit and a branch by its whole name. The rest is found among what is here.
    if (text.length < 2 || (/\s/.test(text) && searchOf(text).by === "text")) return setAsked([]);
    let gone = false;
    const timer = setTimeout(async () => {
      const answer = await readRuns(get, { q: text }, tenant);
      if (!gone && answer.ok) setAsked(answer.value.runs.slice(0, 20));
    }, ASK_MS);
    return () => {
      gone = true;
      clearTimeout(timer);
    };
  }, [text, tenant]);

  const mine = loaded?.mine;
  const runs = loaded?.runs ?? [];
  const known = new Set(runs.map(({ id }) => id));
  const more = text ? asked.filter(({ id }) => !known.has(id)) : [];
  // Who types a number or an address means one thing, and it stands above everything that only has these letters in it.
  const exact = ["number", "run"].includes(searchOf(text).by) ? [...runs, ...more].filter((each) => isMatch(each, text)) : null;
  const named = exact && (byNumber(exact, text) ?? (exact.length ? [{ title: "Run", runs: exact }] : []));
  const shown = exact ? [] : text ? runs.slice(0, LOADED) : runs.slice(0, NEWEST);
  const axis = useMemo(() => axisFor(runs.slice(0, NEWEST).map((run) => Math.max(tookOf(run) ?? 0, run.usual_ms ?? 0)), { cover: 0.9, ticks: 4 }).axis, [runs]);
  const first = named?.[0] ? runHref(named[0].runs[0]!.id) : mine?.failure ? errorHref(mine) : shown[0] && runHref(shown[0].id);
  // What came after the list was there stands above what it had marked.
  useEffect(() => {
    if (first && !moved.current) command.setValue(first);
  }, [first, command]);
  const settings = places.find(({ label }) => label === "Settings")?.href ?? "/organizations";
  const slug = settings.split("/")[2];
  // The one of the scope at once; those of several only to be found.
  const organizations = slug ? [slug] : text ? slugs.slice(0, 5) : [];
  const platform = places.some(({ href }) => href === "/platform");

  const act = (value: string, inNewTab: boolean) => {
    if (value.startsWith("/")) {
      if (inNewTab) return void open(value, "_blank", "noopener");
      onClose();
      going();
      router.push(value as Route);
      return;
    }
    const run = actions.current.get(value);
    onClose();
    run?.();
  };
  actions.current = new Map(page.map(([key, { run }]) => [`key ${key}`, run]));
  if (mine) {
    actions.current.set("again", async () => {
      const answer = await post<Rerun>(`/api/v1/runs/${mine.id}/rerun`, { jobs: "failed" });
      if (!answer.ok) return toast("failed", `Nothing runs again. ${answer.error.message}`);
      toast("done", `${count(answer.value.jobs.length, "job")} of “${titleOf(mine)}” ${answer.value.jobs.length === 1 ? "runs" : "run"} again`);
      router.refresh();
    });
  }
  const run = (each: RunSummary, extra?: string) => <RunItem key={each.id} run={each} axis={axis} numbered={exact !== null} extra={extra} />;

  return (
    <div
      onKeyDownCapture={(event) => {
        // Here and not in the list, whose first Escape would only empty the field.
        if (event.key === "Escape" && !event.nativeEvent.isComposing) {
          event.preventDefault();
          event.stopPropagation();
          return onClose();
        }
        if (event.key !== "Enter" || !(event.ctrlKey || event.metaKey) || !at.current?.startsWith("/")) return;
        event.preventDefault();
        event.stopPropagation();
        act(at.current, true);
      }}
    >
      <Command
        controller={command}
        filter="contains"
        onQueryChange={(next) => setQuery(next)}
        onValueChange={(value, { reason }) => {
          at.current = value as string | null;
          if (reason === "list-navigation" || reason === "item-hover") moved.current = true;
        }}
        onAction={(value) => act(value as string, false)}
      >
        <CommandInput aria-label="Jump to" placeholder="Run, branch, repository, worker or place" />
        <CommandEmpty>{loaded?.whole ? `Nothing matches “${text}”. Try a branch, a #number or a commit.` : "Reading the names of the repositories…"}</CommandEmpty>
        <CommandList className="max-sm:max-h-[70dvh]!">
          {mine?.failure ? (
            <CommandGroup heading="Needs you">
              <CommandItem value={errorHref(mine)!} label={`Open the error of ${titleOf(mine)}`}>
                <Mark>
                  <FileTextIcon className="size-4 text-fail" />
                </Mark>
                <span className="min-w-0 flex-1 truncate">
                  Open the error of <span className="text-muted-foreground">{titleOf(mine)}</span>
                </span>
              </CommandItem>
              <CommandItem value="again" label={`Run failed jobs again of ${titleOf(mine)}`}>
                <Mark>
                  <RotateCcwIcon />
                </Mark>
                <span className="min-w-0 flex-1 truncate">
                  Run {mine.failure.failed_jobs === 1 ? "its failed job" : `its ${mine.failure.failed_jobs} failed jobs`} again
                </span>
              </CommandItem>
            </CommandGroup>
          ) : null}
          {named?.map(({ title, runs }) => (
            <CommandGroup key={title} heading={title}>
              {runs.slice(0, NEWEST).map((each) => run(each, text))}
            </CommandGroup>
          ))}
          {loaded === null ? (
            <div role="status" className="flex flex-col">
              <span className="px-2 pt-3 pb-1 text-xs text-faint">Runs</span>
              <span className="sr-only">Reading runs</span>
              {[58, 44, 66, 51, 39, 62, 48].map((width) => (
                <span key={width} className="flex h-9 items-center gap-2.5 px-2 pointer-coarse:h-11">
                  <Skeleton className="size-3.5" />
                  <span style={{ width: `${width}%` }}>
                    <Skeleton className="h-3 w-full" />
                  </span>
                </span>
              ))}
            </div>
          ) : shown.length ? (
            <CommandGroup heading="Runs">{shown.map((each) => run(each))}</CommandGroup>
          ) : null}
          {page.length ? (
            <CommandGroup heading="This page">
              {page.map(([key, { label }]) => (
                <CommandItem key={key} value={`key ${key}`} label={label}>
                  <Mark>
                    <ArrowRightIcon />
                  </Mark>
                  <span className="min-w-0 flex-1 truncate">{label}</span>
                  <Keys>{[key.toUpperCase()]}</Keys>
                </CommandItem>
              ))}
            </CommandGroup>
          ) : null}
          <CommandGroup heading="Go to">
            {places.map(({ label, href, key, words }) => (
              <CommandItem key={href} value={href} label={label} keywords={words}>
                <Mark>
                  <ArrowRightIcon />
                </Mark>
                <span className="min-w-0 flex-1 truncate">{label}</span>
                <Keys>{["G", key.toUpperCase()]}</Keys>
              </CommandItem>
            ))}
          </CommandGroup>
          {text && loaded ? (
            <>
              {loaded.repositories.length ? (
                <CommandGroup heading="Repositories">
                  {loaded.repositories.map(({ id, name, state }) => (
                    <CommandItem key={id} value={repositoryHref(id)} label={name}>
                      <Mark>{state ? <StateGlyph state={state} /> : <FolderGit2Icon />}</Mark>
                      <span className="min-w-0 flex-1 truncate">{name}</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              ) : null}
              {loaded.workers.length ? (
                <CommandGroup heading="Workers">
                  {loaded.workers.map(({ id, name, arch, connected }) => (
                    <CommandItem key={id} value={workerHref(id)} label={name} keywords={[arch]}>
                      <Mark>
                        <ServerIcon />
                      </Mark>
                      <span className="min-w-0 flex-1 truncate">{name}</span>
                      <span className={connected ? "text-xs text-faint" : "text-xs text-warn"}>{connected ? arch : "offline"}</span>
                    </CommandItem>
                  ))}
                </CommandGroup>
              ) : null}
            </>
          ) : null}
          {organizations.map((slug) => (
            <CommandGroup key={slug} heading={`Settings of ${slug}`}>
              {ORGANIZATION.map(([section, label]) => (
                <CommandItem key={section} value={`${organizationHref(slug, section)}${section ? "" : "?"}`} label={`${label} of ${slug}`} keywords={["settings"]}>
                  <Mark>
                    <SettingsIcon />
                  </Mark>
                  {label}
                </CommandItem>
              ))}
            </CommandGroup>
          ))}
          {platform ? (
            <CommandGroup heading="Platform">
              {PLATFORM.map(([section, label]) => (
                <CommandItem key={section} value={`${platformHref(section)}${section ? "" : "?"}`} label={`${label} of the platform`} keywords={["platform"]}>
                  <Mark>
                    <ShieldIcon />
                  </Mark>
                  {label}
                </CommandItem>
              ))}
            </CommandGroup>
          ) : null}
          {more.length && !exact ? <CommandGroup heading={searchOf(text).by === "text" ? `Runs of ${text}` : "More runs"}>{more.map((each) => run(each, text))}</CommandGroup> : null}
        </CommandList>
        <div className="flex h-9 shrink-0 items-center gap-4 border-t bg-well px-4 text-xs text-faint pointer-coarse:hidden">
          <span className="flex items-center gap-1.5">
            <Kbd>↑</Kbd>
            <Kbd>↓</Kbd> Move
          </span>
          <span className="flex items-center gap-1.5">
            <Kbd>↵</Kbd> Open
          </span>
          <span className="flex items-center gap-1.5">
            <Kbd>Ctrl ↵</Kbd> In a new tab
          </span>
        </div>
      </Command>
    </div>
  );
}

const Mark = ({ children }: { children: ReactNode }) => <span className="flex w-4 shrink-0 justify-center text-faint">{children}</span>;

const Keys = ({ children }: { children: string[] }) => (
  <span className="flex gap-1">
    {children.map((key) => (
      <Kbd key={key}>{key}</Kbd>
    ))}
  </span>
);

function RunItem({ run, axis, numbered, extra }: { run: RunSummary; axis: number; numbered?: boolean; /** What found it, so that the filter keeps it. */ extra?: string }) {
  const { repository, author, sha, state } = run;
  const ref = refOf(run);
  const title = titleOf(run);
  const words = [repository.name, `${repository.tenant}/${repository.name}`, ref, run.head_ref, run.ref && refName(run.ref), author, sha, state, extra].filter((word): word is string => Boolean(word));
  return (
    <CommandItem value={runHref(run.id)} label={title} keywords={words}>
      <Mark>
        <RunMark run={run} label />
      </Mark>
      <Origin run={run} numbered={numbered} className={numbered ? "max-w-32 shrink-0 sm:w-32" : "w-32 shrink-0 max-sm:hidden"} />
      <span className="min-w-0 flex-1 truncate">{title}</span>
      <span className="w-24 shrink-0 max-sm:hidden">{run.jobs ? <RunShape lanes={lanesOf(run.jobs)} axis={axis} usual={null} since={isUnderWay(run) ? run.queued_ms : null} size="sm" /> : null}</span>
      <RunTime run={run} className="w-12 shrink-0 text-right text-xs" />
    </CommandItem>
  );
}
