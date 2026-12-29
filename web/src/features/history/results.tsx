"use client";
import { type ReactNode, useEffect, useRef, useState } from "react";
import { get } from "@/api/browser";
import type { RepositoryMatches } from "@/api/work";
import { BusyButton } from "@/components/form/busy-button";
import { sentence } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Link } from "@/components/ui/link";
import { plain } from "@/features/logs/ansi";
import { count } from "@/lib/format";
import { groupBy } from "@/lib/group";
import { logHref, runHref } from "@/lib/routes";
import { around, covered, foundSentence, joined, searchPath } from "./matches";

interface OneSearch {
  repository: string;
  q: string;
  runs: string;
  first: RepositoryMatches;
}

interface ResultsProps {
  /** Which search it is. Another one starts anew. */
  of: string;
  /** The form. It stays from one search to the next, because somebody may be typing in it when an answer comes. */
  filters: ReactNode;
  search?: OneSearch;
  /** Without a search that was answered: what stands above the form, and below it. */
  head?: ReactNode;
  children?: ReactNode;
}

export function Results({ of, filters, search, head, children }: ResultsProps) {
  const first = search?.first;
  /** With what searching further back has found since. */
  const [further, setFurther] = useState<{ first: RepositoryMatches; found: RepositoryMatches } | null>(null);
  const found = further && further.first === first ? further.found : first;
  return (
    <>
      <div role="status">{found ? <PageHead title={foundSentence(found)} facts={covered(found)} /> : head}</div>
      {filters}
      <div className={children ? undefined : "border-t"}>{search && found ? <Matches key={of} {...search} found={found} onFound={(found) => setFurther({ first: search.first, found })} /> : children}</div>
    </>
  );
}

function Matches({ repository, q, runs, found, onFound }: OneSearch & { found: RepositoryMatches; onFound: (found: RepositoryMatches) => void }) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const reading = useRef(false);
  const gone = useRef(false);
  useEffect(() => {
    gone.current = false;
    return () => {
      gone.current = true;
    };
  }, []);

  async function more() {
    if (reading.current || !found.next) return;
    reading.current = true;
    setBusy(true);
    setError(null);
    const result = await get<RepositoryMatches>(searchPath(repository, q, runs, found.next));
    if (gone.current) return;
    reading.current = false;
    setBusy(false);
    if (result.ok) onFound(joined(found, result.value));
    else setError(sentence(result.error.message));
  }

  const { matches } = found;
  const groups = groupBy(matches, ({ attempt }) => attempt);
  return (
    <>
      {[...groups].map(([attempt, lines]) => {
        const { run, number, job } = lines[0]!;
        return (
          <section key={attempt} aria-label={`${job} in run #${number}`} className="border-b">
            <h2 className="flex h-9 items-center gap-2 px-(--gutter) text-sm">
              <Link href={logHref(run, attempt)} className="truncate font-medium hover:underline">
                {job}
              </Link>
              <span className="shrink-0 text-xs text-muted-foreground">
                in{" "}
                <Link href={runHref(run)} className="hover:text-foreground hover:underline">
                  run #{number}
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
    </>
  );
}
