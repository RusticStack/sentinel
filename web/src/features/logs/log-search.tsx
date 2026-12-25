import { type SubmitEvent, useEffect, useRef, useState } from "react";
import { explain, get } from "@/api/browser";
import type { AttemptId, LogFrame, LogMatches } from "@/api/types";
import { Button } from "@/ui/button";
import { useShortcut } from "@/ui/shortcuts";
import { plain } from "./ansi";
import type { LogView } from "./view";

const PER_PAGE = 200;
/** One press of a button searches at most this many 4 MiB stretches before it reports back. */
const STRETCHES = 16;
const KEPT = 1000;

interface Match extends LogFrame {
  /** Which of its frame's matches this is. */
  nth: number;
}

interface Found {
  needle: string;
  matches: Match[];
  /** Where to go on; null once the whole stored log was searched. */
  more: { after: number; carry: string | null } | null;
  busy: boolean;
  error: string | null;
}

export function LogSearch({
  attempt,
  view,
  initial,
  stepName,
}: {
  attempt: AttemptId;
  view: LogView | null;
  initial: string;
  stepName: (step: number) => string;
}) {
  const input = useRef<HTMLInputElement>(null);
  const [found, setFound] = useState<Found | null>(null);
  const [at, setAt] = useState(-1);
  /** The search in progress; a newer one ends it, so a late answer can never mix two searches. */
  const running = useRef<AbortController | null>(null);
  useEffect(() => () => running.current?.abort(), []);

  useEffect(() => {
    if (initial) view?.highlight(initial);
  }, [view, initial]);

  function go(matches: Match[], index: number, needle: string) {
    const match = matches[index];
    if (!match) return;
    setAt(index);
    void view?.showMatch(match.seq, match.nth, needle);
  }

  async function search(needle: string, before: Found | null) {
    running.current?.abort();
    const stop = new AbortController();
    running.current = stop;
    const matches = before ? [...before.matches] : [];
    let from = before?.more ?? { after: 0, carry: null as string | null };
    let more: Found["more"] = from;
    let error: string | null = null;
    setFound({ needle, matches, more, busy: true, error });
    if (!before) setAt(-1);
    try {
      for (let i = 0; i < STRETCHES && more && matches.length < (before?.matches.length ?? 0) + PER_PAGE; i++) {
        const query = new URLSearchParams({ q: needle, after: String(from.after), limit: String(PER_PAGE) });
        if (from.carry) query.set("carry", from.carry);
        const page = await get<LogMatches>(`/api/v1/attempts/${attempt}/logs/search?${query}`, stop.signal);
        if (!page.ok) {
          error = explain(page.error);
          break;
        }
        for (const match of page.value.matches) {
          const last = matches.at(-1);
          matches.push({ ...match, nth: last?.seq === match.seq ? last.nth + 1 : 0 });
        }
        more = page.value.next_after === null ? null : { after: page.value.next_after, carry: page.value.next_carry };
        if (more) from = more;
      }
    } catch {
      return;
    }
    setFound({ needle, matches, more: matches.length < KEPT ? more : null, busy: false, error });
    if (!before) go(matches, 0, needle);
  }

  function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const needle = input.current!.value;
    if (!needle) return clear();
    if (found && !found.busy && found.needle === needle && found.matches.length) return next(1);
    view?.highlight(needle);
    void search(needle, null);
  }

  function clear() {
    running.current?.abort();
    setFound(null);
    setAt(-1);
    input.current!.value = "";
    view?.highlight("");
  }

  function next(by: 1 | -1) {
    if (!found?.matches.length) return;
    go(found.matches, (at + by + found.matches.length) % found.matches.length, found.needle);
  }

  useShortcut("/", "Search this log", () => input.current?.focus());
  useShortcut("n", "Next match", () => next(1));
  useShortcut("N", "Previous match", () => next(-1));

  const total = found?.matches.length ?? 0;
  return (
    <div>
      <form role="search" aria-label="Search this log" onSubmit={submit} className="flex flex-wrap items-center gap-3">
        <label htmlFor="log-search" className="sr-only">
          Text to find in this log
        </label>
        <input
          ref={input}
          id="log-search"
          type="search"
          defaultValue={initial}
          placeholder="Find exact text"
          maxLength={256}
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          className="field min-w-0 flex-1 basis-48 md:max-w-sm"
        />
        <Button type="submit">Find</Button>
        {found ? (
          <>
            <Button onClick={() => next(-1)} disabled={!total}>
              Previous
            </Button>
            <Button onClick={() => next(1)} disabled={!total}>
              Next
            </Button>
            <Button onClick={clear}>Clear</Button>
          </>
        ) : null}
        <p role="status" className="text-small text-quiet">
          {found ? summary(found, at) : ""}
        </p>
      </form>
      {found?.error ? (
        <p role="alert" className="mt-2 text-fail">
          The search stopped: {found.error}
        </p>
      ) : null}
      {total ? (
        <ol aria-label="Matching lines" className="mt-2 max-h-36 overflow-auto rounded-panel border border-line">
          {found!.matches.map((match, i) => (
            <li key={`${match.seq}.${match.nth}`}>
              <button
                type="button"
                aria-current={i === at || undefined}
                onClick={() => go(found!.matches, i, found!.needle)}
                className="flex min-h-6 w-full items-baseline gap-3 px-3 py-0.5 text-left hover:bg-surface aria-[current]:bg-raised"
              >
                <span className="w-24 shrink-0 text-small break-words text-quiet">{stepName(match.step)}</span>
                <span className="min-w-0 flex-1 truncate font-mono text-[0.75rem]">{plain(match.text).trim()}</span>
              </button>
            </li>
          ))}
        </ol>
      ) : null}
      {found?.more && !found.busy ? (
        <Button className="mt-2" onClick={() => search(found.needle, found)}>
          Search the rest of the log
        </Button>
      ) : null}
    </div>
  );
}

function summary({ matches, more, busy }: Found, at: number): string {
  if (busy) return "Searching…";
  const all = `${matches.length.toLocaleString("en")}${more ? " so far" : ""}`;
  if (!matches.length) return more ? "Nothing yet in the part searched" : "Not in this log";
  return at < 0 ? `${all} found` : `${at + 1} of ${all}`;
}
