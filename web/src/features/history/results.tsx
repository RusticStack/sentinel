"use client";
import { useRef, useState } from "react";
import { explain, get } from "@/api/browser";
import type { RepositoryMatches } from "@/api/work";
import { plain } from "@/features/logs/ansi";
import { count, shortId } from "@/lib/format";
import { groupBy } from "@/lib/group";
import { logHref, runHref } from "@/lib/routes";
import { Button } from "@/ui/button";
import { Link } from "@/ui/link";
import { say } from "@/ui/toast";
import { around, covered, joined, searchPath } from "./matches";

/** The matches of one search. The page gives each search its own copy of this, by key. */
export function Results({ repository, q, runs, first }: { repository: string; q: string; runs: string; first: RepositoryMatches }) {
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
    if (!result.ok) return setError(explain(result.error));
    setFound((before) => joined(before, result.value));
    say(`${count(result.value.matches.length, "more line")} found.`);
  }

  const groups = groupBy(found.matches, ({ attempt }) => attempt);
  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-lead">{found.matches.length ? `${count(found.matches.length, "line")} found` : found.complete ? "No line found" : "No line found yet"}</h2>
        <p className="mt-1 max-w-prose text-quiet">{covered(found)}</p>
      </div>
      {[...groups].map(([attempt, lines]) => {
        const { run, job } = lines[0]!;
        return (
          <section key={attempt} aria-label={`${job} in run ${shortId(run).slice(4)}`}>
            <h3 className="font-semibold">
              <Link href={logHref(run, attempt)} className="underline">
                {job}
              </Link>{" "}
              <span className="font-normal text-quiet">
                in{" "}
                <Link href={runHref(run)} className="underline">
                  run {shortId(run).slice(4)}
                </Link>
              </span>
            </h3>
            <ul className="mt-1 border-t border-line">
              {lines.map(({ seq, text, stream }, i) => {
                const [before, hit, after] = around(plain(text), q);
                return (
                  <li key={`${seq} ${i}`} className="border-b border-line">
                    <Link href={logHref(run, attempt, { seq, q })} className="block px-2 py-1 font-mono text-[0.75rem] leading-[1.125rem] break-all whitespace-pre-wrap hover:bg-surface">
                      {stream === "stderr" ? <span className="sr-only">Error output: </span> : null}
                      {before}
                      {hit ? <mark className="bg-ink text-on-ink">{hit}</mark> : null}
                      {after}
                    </Link>
                  </li>
                );
              })}
            </ul>
          </section>
        );
      })}
      <p role="alert" className="text-fail empty:hidden">
        {error ? `The search could not go on. ${error}` : null}
      </p>
      {found.next ? (
        <Button busy={busy} onClick={more}>
          {busy ? "Searching…" : "Search further back"}
        </Button>
      ) : null}
    </div>
  );
}
