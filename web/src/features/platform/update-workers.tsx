"use client";
import type { Updates, WorkerUpdate } from "@/api/administration";
import { BusyButton } from "@/components/form/busy-button";
import { useChange } from "@/components/form/use-change";
import { StateGlyph } from "@/components/state";
import { Link } from "@/components/ui/link";
import { Command } from "@/features/workers/command";
import { workerHref } from "@/lib/places";
import { byHand, wordsOf } from "./updates";

const MARKS: Partial<Record<WorkerUpdate["state"], string>> = { current: "passed", drains: "running", updates: "running", failed: "failed" };

/** The workers with their versions, and how far each one is. */
export function UpdateWorkers({ of }: { of: Updates }) {
  const { busy, press } = useChange();
  const { workers, workers_follow: follow } = of;
  if (!workers.length) return <p className="border-t px-(--gutter) py-3 text-muted-foreground">There are no workers.</p>;
  const some = workers.some((worker) => byHand(worker, follow));
  const more = follow && workers.some(({ state }) => state === "failed" || state === "later" || state === "waits");
  return (
    <>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2.5 border-t px-(--gutter) py-3">
        <p className="min-w-0 max-w-[72ch] flex-1 basis-72 text-muted-foreground">
          {follow && of.mode === "off" ? "They follow to the controller's version when you say so, one after another, each once its jobs are done." : follow ? "After an update of the controller they follow by themselves, one after another, each once its jobs are done. The first that fails ends the series." : "This build of the controller is not a signed release, so its workers are upgraded by hand."}
        </p>
        {more ? (
          <div className="md:ml-auto">
            <BusyButton size="sm" busy={busy === "workers"} onClick={() => press("workers", "/api/v1/admin/updates/workers", { body: {} }, "The workers follow, one after another.", "No worker was asked.")}>
              Update workers
            </BusyButton>
          </div>
        ) : null}
      </div>
      <ul aria-label="Workers and their versions">
        {workers.map((worker) => (
          <li key={worker.id} className="grid grid-cols-[16px_minmax(0,1fr)] gap-x-2.5 border-t px-(--gutter) py-2.5 md:grid-cols-[16px_minmax(0,240px)_120px_minmax(0,1fr)]">
            <span className="flex h-5 items-center">
              <StateGlyph state={byHand(worker, follow) ? "warning" : (MARKS[worker.state] ?? "queued")} />
            </span>
            <Link href={workerHref(worker.id)} className="truncate font-medium underline-offset-4 hover:underline">
              {worker.name}
            </Link>
            <span className="max-md:col-start-2">{worker.version ?? "Not known"}</span>
            <span className="min-w-0 [overflow-wrap:anywhere] text-muted-foreground max-md:col-start-2">{wordsOf(worker, follow)}</span>
          </li>
        ))}
      </ul>
      {some ? (
        <div className="border-t px-(--gutter) py-3 text-muted-foreground">
          A worker that is upgraded by hand needs this on its machine:
          <Command text={of.workers_command} />
        </div>
      ) : null}
    </>
  );
}
