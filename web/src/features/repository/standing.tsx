"use client";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { get } from "@/api/browser";
import type { Topic } from "@/api/live";
import type { RepositorySummary } from "@/api/types";
import { useChanges } from "@/components/shell/changes";
import { StateGlyph, StateWord } from "@/components/state";
import { insteadWords } from "@/lib/states";

const TOPICS: readonly Topic[] = ["repositories"];

/** How its default branch does, kept current while the page is open. The server draws what did not start, and does so again when that changed. */
export function BranchStanding({ initial, at, path }: { initial: RepositorySummary; /** When the server read it. */ at: number; /** Where it is read. */ path: string }) {
  const [{ branch, state, instead }, setSummary] = useState(initial);
  const router = useRouter();
  useChanges(TOPICS, at, async () => {
    const answer = await get<RepositorySummary>(path);
    if (!answer.ok) return answer.error;
    setSummary(answer.value);
    if (JSON.stringify(answer.value.unstarted) !== JSON.stringify(initial.unstarted)) router.refresh();
    return null;
  });
  if (!state && instead) return <span>Default branch not known, {insteadWords(instead)}</span>;
  if (!state) return <span>{branch ? `No finished run of ${branch} yet` : "No finished run yet"}</span>;
  return (
    <span className="inline-flex min-w-0 items-center gap-1.5">
      <StateGlyph state={state} size={14} />
      <span className="truncate">
        {branch ? (
          <>
            {branch} <StateWord state={state} />
          </>
        ) : (
          <>
            <StateWord state={state} /> on {instead?.branch}
          </>
        )}
      </span>
    </span>
  );
}
