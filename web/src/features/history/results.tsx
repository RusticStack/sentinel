"use client";
import { type ReactNode, useRef, useState } from "react";
import { get } from "@/api/browser";
import type { RepositoryMatches } from "@/api/work";
import { BusyButton } from "@/components/form/busy-button";
import { sentence } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Link } from "@/components/ui/link";
import { plain } from "@/features/logs/ansi";
import { count, shortId } from "@/lib/format";
import { groupBy } from "@/lib/group";
import { logHref, runHref } from "@/lib/routes";
import { around, covered, foundSentence, joined, searchPath } from "./matches";

/** The matches of one search. The page gives each search its own copy of this, by key. */
export function Results({ repository, q, runs, first, filters }: { repository: string; q: string; runs: string; first: RepositoryMatches; filters: ReactNode }) {
  const [found, setFound] = useState(first);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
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
  const groups = groupBy(matches, ({ attempt }) => attempt);
  return (
    <>
      <div role="status">
        <PageHead title={foundSentence(found)} facts={covered(found)} />
      </div>
      {filters}
      <div className="border-t">
          {[...groups].map(([attempt, lines]) => {
            const { run, job } = lines[0]!;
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
                  {lines.map(({ seq, text, stream }, i) => {
                    const [before, hit, after] = around(plain(text), q);
                    return (
                      <li key={i}>
                        <Link
                          href={logHref(run, attempt, { seq, q })}
                          className="block px-(--gutter) py-0.5 font-mono text-xs leading-5 whitespace-pre-wrap -outline-offset-2! [overflow-wrap:anywhere] hover:bg-muted"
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
    </>
  );
}
