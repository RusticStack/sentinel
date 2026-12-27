"use client";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { get } from "@/api/browser";
import type { FailureReason } from "@/api/types";
import type { RepositoryMatch, RepositoryMatches } from "@/api/work";
import { BusyButton } from "@/components/form/busy-button";
import { WithPanel } from "@/components/page/layouts";
import { sentence } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { Skeleton } from "@/components/ui/skeleton";
import { plain } from "@/features/logs/ansi";
import { type Excerpt, readExcerpt } from "@/features/runs/excerpt";
import { count, shortId } from "@/lib/format";
import { groupBy } from "@/lib/group";
import { logHref, runHref } from "@/lib/routes";
import { cn } from "@/lib/utils";
import { around, covered, foundSentence, joined, searchPath } from "./matches";

/** The matches of one search. The page gives each search its own copy of this, by key. */
export function Results({ repository, q, runs, first, filters }: { repository: string; q: string; runs: string; first: RepositoryMatches; filters: ReactNode }) {
  const [found, setFound] = useState(first);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [chosen, setChosen] = useState(0);
  const reading = useRef(false);

  async function more() {
    if (reading.current || !found.next) return;
    reading.current = true;
    setBusy(true);
    setError(null);
    const result = await get<RepositoryMatches>(searchPath(repository, q, runs, found.next));
    reading.current = false;
    setBusy(false);
    if (result.ok) setFound((before) => joined(before, result.value));
    else setError(sentence(result.error.message));
  }

  const { matches } = found;
  const groups = groupBy(matches.map((match, i) => ({ match, i })), ({ match }) => match.attempt);
  const match = matches[chosen];
  return (
    <>
      <div role="status">
        <PageHead title={foundSentence(found)} facts={covered(found)} />
      </div>
      {filters}
      <WithPanel panel={match ? <Around of={match} q={q} /> : null}>
        <div className="border-t">
          {[...groups].map(([attempt, lines]) => {
            const { run, job } = lines[0]!.match;
            return (
              <section key={attempt} aria-label={`${job} in run ${shortId(run).slice(4)}`} className="border-b">
                <h2 className="flex h-9 items-center gap-2 px-(--gutter) text-sm">
                  <Link href={logHref(run, attempt)} className="truncate font-medium hover:underline">
                    {job}
                  </Link>
                  <span className="shrink-0 text-xs text-muted-foreground">
                    in{" "}
                    <Link href={runHref(run)} className="font-mono hover:text-foreground hover:underline">
                      run {shortId(run).slice(4)}
                    </Link>
                    , {count(lines.length, "line")}
                  </span>
                </h2>
                <ul className="bg-well pb-1">
                  {lines.map(({ match: { seq, text, stream }, i }) => {
                    const [before, hit, after] = around(plain(text), q);
                    return (
                      <li key={i}>
                        <Link
                          href={logHref(run, attempt, { seq, q })}
                          onFocus={() => setChosen(i)}
                          onPointerEnter={() => setChosen(i)}
                          className={cn("block px-(--gutter) py-0.5 font-mono text-xs leading-5 whitespace-pre-wrap -outline-offset-2! [overflow-wrap:anywhere] hover:bg-muted", i === chosen && "xl:bg-accent xl:shadow-[inset_2px_0_0_var(--foreground)]")}
                        >
                          {stream === "stderr" ? <span className="sr-only">Error output: </span> : null}
                          {before}
                          {hit ? <mark className="bg-[color-mix(in_oklab,var(--warn)_32%,transparent)] text-inherit">{hit}</mark> : null}
                          {after}
                        </Link>
                      </li>
                    );
                  })}
                </ul>
              </section>
            );
          })}
          <p role="alert" className="px-(--gutter) pt-3 text-fail empty:hidden">
            {error ? `The search could not go on. ${error}` : null}
          </p>
          {found.next ? (
            <div className="px-(--gutter) py-3">
              <BusyButton busy={busy} onClick={more}>
                {busy ? "Searching…" : "Search further back"}
              </BusyButton>
            </div>
          ) : null}
        </div>
      </WithPanel>
    </>
  );
}

const lines = new Map<string, Promise<Excerpt | null>>();
const WAIT_MS = 120;

/** The lines around a match. Only where there is room beside the list, and once the reader rests on one. */
function Around({ of, q }: { of: RepositoryMatch; q: string }) {
  const { run, attempt, job, seq } = of;
  const key = `${attempt} ${seq}`;
  const [read, setRead] = useState<{ key: string; excerpt: Excerpt | null } | null>(null);
  useEffect(() => {
    if (!matchMedia("(min-width: 1280px)").matches) return;
    let gone = false;
    const timer = setTimeout(() => {
      const reason = { attempt, path: null, line: null, step: null, log_seq: seq, log_line: null, end_line: null } as FailureReason;
      const answer = lines.get(key) ?? readExcerpt(get, reason);
      lines.set(key, answer);
      void answer.then((excerpt) => gone || setRead({ key, excerpt }));
    }, WAIT_MS);
    return () => {
      gone = true;
      clearTimeout(timer);
    };
  }, [key, attempt, seq]);
  const excerpt = read?.key === key ? read.excerpt : undefined;
  return (
    <section aria-label="Lines around the match" className="py-4">
      <div className="flex items-center justify-between gap-3 px-(--gutter)">
        <h2 className="min-w-0 truncate font-medium">{job}</h2>
        <Link href={logHref(run, attempt, { seq, q })} className={buttonVariants({ size: "sm" })}>
          Open log
        </Link>
      </div>
      <div className="mt-3 border-y bg-well py-2 font-mono text-xs leading-5">
        {excerpt === undefined ? (
          Array.from({ length: 8 }, (_, i) => (
            <div key={i} className="flex h-5 items-center px-(--gutter)">
              <Skeleton className={`h-2.5 ${["w-48", "w-56", "w-40"][i % 3]}`} />
            </div>
          ))
        ) : excerpt === null ? (
          <p className="px-(--gutter) font-sans text-muted-foreground">The lines around it could not be read.</p>
        ) : (
          excerpt.lines.map((text, i) => {
            const [before, hit, after] = around(text, q);
            return (
              <div key={i} className="flex">
                <span className="w-14 shrink-0 pr-3 text-right text-faint select-none">{excerpt.first + i}</span>
                <span className="min-w-0 pr-3 whitespace-pre-wrap [overflow-wrap:anywhere]">
                  {before}
                  {hit ? <mark className="bg-[color-mix(in_oklab,var(--warn)_32%,transparent)] text-inherit">{hit}</mark> : null}
                  {after}
                </span>
              </div>
            );
          })
        )}
      </div>
    </section>
  );
}
