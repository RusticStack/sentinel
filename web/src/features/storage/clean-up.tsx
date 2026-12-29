"use client";
import { useState } from "react";
import type { Cleanup } from "@/api/administration";
import { useChange } from "@/components/form/use-change";
import { Ago, At } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";
import { bytes, count, utc } from "@/lib/format";
import { later } from "@/lib/later";
import { useOverTime } from "@/lib/clock";

const CleanUpDialog = later(() => import("./clean-up-dialog"));

interface CleanUpProps {
  /** The organization, and its address for clean-ups: the platform's own or that of its administrators. */
  slug: string;
  path: string;
  /** The caller acts for the platform, which alone calls off what the platform asked for. */
  platform: boolean;
  repositories: string[];
  cleanups: Cleanup[];
}

/** Deleting before the time is over, and what was asked for so far. */
export function CleanUp({ slug, path, platform, repositories, cleanups }: CleanUpProps) {
  const [asking, setAsking] = useState(false);
  const { busy, press } = useChange();
  return (
    <>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2.5 px-(--gutter) pb-4">
        <p className="min-w-0 flex-1 basis-72 text-muted-foreground">Logs or artifacts can go before their time is over. Runs and their results stay, and so does whatever is pinned.</p>
        <Button size="sm" aria-haspopup="dialog" onClick={() => setAsking(true)}>
          Delete old logs or artifacts
        </Button>
      </div>
      {cleanups.length ? (
        <ul aria-label={`Clean-ups of ${slug}`} className="divide-y border-t">
          {cleanups.map((cleanup) => (
            <li key={cleanup.id} className="flex flex-wrap items-center gap-x-6 gap-y-1 px-(--gutter) py-2.5">
              <div className="min-w-0 flex-1 basis-72">
                <p className="break-words">
                  {cleanup.kind === "logs" ? "Logs" : "Artifacts"} of {cleanup.repo ?? "all repositories"} from before {utc(cleanup.before_ms)}
                </p>
                <p className="text-xs break-words text-muted-foreground">
                  By {whose(cleanup.by)}, <Ago ms={cleanup.created_ms} />
                </p>
              </div>
              <Standing {...cleanup} />
              {cleanup.state === "open" && (platform || !cleanup.by.platform) ? (
                <Button size="sm" disabled={busy !== null} onClick={() => press(cleanup.id, `${path}/${cleanup.id}`, { method: "DELETE" }, "The clean-up is called off.", "It goes on.")}>
                  Call off
                </Button>
              ) : null}
            </li>
          ))}
        </ul>
      ) : null}
      {asking ? <CleanUpDialog slug={slug} path={path} repositories={repositories} onClose={() => setAsking(false)} /> : null}
    </>
  );
}

const whose = ({ name, platform }: Cleanup["by"]) => name ?? (platform ? "an administrator of the platform" : "somebody who has left");

function Standing({ state, items, bytes: size, starts_ms, kind }: Cleanup) {
  const waits = useOverTime((now) => Number(state === "open" && now < starts_ms)) === 1;
  const gone = `${count(items, kind === "logs" ? "log" : "artifact")}, ${bytes(size)}`;
  return (
    <p className="text-muted-foreground" suppressHydrationWarning>
      {waits ? (
        <>
          Begins <At ms={starts_ms} />
        </>
      ) : state === "open" ? (
        `Deleting: ${gone} so far`
      ) : state === "done" ? (
        `Deleted ${gone}`
      ) : items ? (
        `Called off after ${gone}`
      ) : (
        "Called off, nothing was deleted"
      )}
    </p>
  );
}
