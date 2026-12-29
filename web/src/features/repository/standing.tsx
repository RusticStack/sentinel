"use client";
import { useState } from "react";
import { get } from "@/api/browser";
import type { Topic } from "@/api/live";
import type { RepositorySummary } from "@/api/types";
import { useChanges } from "@/components/shell/changes";
import { StateGlyph, StateWord } from "@/components/state";

const TOPICS: readonly Topic[] = ["repositories"];

/** How its default branch does, kept current while the page is open. */
export function BranchStanding({ initial, at, path }: { initial: RepositorySummary; /** When the server read it. */ at: number; /** Where it is read. */ path: string }) {
  const [{ branch, state }, setSummary] = useState(initial);
  useChanges(TOPICS, at, async () => {
    const answer = await get<RepositorySummary>(path);
    if (!answer.ok) return answer.error;
    setSummary(answer.value);
    return null;
  });
  if (!state) return <span>{branch ? `No finished run of ${branch} yet` : "No finished run yet"}</span>;
  return (
    <span className="inline-flex min-w-0 items-center gap-1.5">
      <StateGlyph state={state} size={14} />
      <span className="truncate">
        {branch ?? "Newest run"} <StateWord state={state} />
      </span>
    </span>
  );
}
