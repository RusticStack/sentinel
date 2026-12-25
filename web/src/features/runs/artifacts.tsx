import { lazy, Suspense, useState } from "react";
import type { Loaded } from "@/api/loaded";
import type { Artifact, Artifacts as ArtifactList } from "@/api/types";
import { bytes, count, NONE, words } from "@/lib/format";
import { Button } from "@/ui/button";
import { Load, Skeleton } from "@/ui/load";
import { Ago } from "@/ui/time";

/** Most visits never open an artifact, so its browser is fetched on the first that does. */
const ArtifactFiles = lazy(() => import("./artifact-files"));

export function Artifacts({
  run,
  artifacts,
  finished,
  onRetry,
}: {
  run: string;
  artifacts: Loaded<ArtifactList>;
  finished: boolean;
  onRetry: () => void;
}) {
  return (
    <section aria-labelledby="artifacts">
      <h2 id="artifacts" className="text-lead">
        Artifacts
      </h2>
      <div className="mt-2">
        <Load of={artifacts} what="the artifacts" onRetry={onRetry}>
          {({ artifacts: list }) =>
            list.length ? (
              <ul className="border-t border-edge">
                {list.map((artifact) => (
                  <Row key={artifact.id} run={run} artifact={artifact} />
                ))}
              </ul>
            ) : (
              <p className="text-quiet">{finished ? "This run stored no artifacts." : "None yet. A job's artifacts appear when it finishes."}</p>
            )
          }
        </Load>
      </div>
    </section>
  );
}

function Row({ run, artifact }: { run: string; artifact: Artifact }) {
  const [open, setOpen] = useState(false);
  const captured = artifact.state === "captured";
  return (
    <li className="border-b border-line py-2.5">
      <div className="flex flex-wrap items-center gap-x-6 gap-y-1">
        <div className="min-w-0 flex-1 basis-56">
          <h3 className="font-semibold break-words">{artifact.name}</h3>
          <p className="text-small text-quiet">
            {artifact.job_name ? `From ${artifact.job_name}, stored ` : "Stored "}
            <Ago ms={artifact.created_ms} />
            {artifact.failure ? <span className="text-fail">. Not kept: {words(artifact.failure)}</span> : captured ? null : `. ${words(artifact.state)}`}
          </p>
        </div>
        <p className="text-small whitespace-nowrap">{captured ? `${count(artifact.entries, "file")}, ${bytes(artifact.bytes)}` : NONE}</p>
        {captured ? (
          <Button aria-expanded={open} onClick={() => setOpen(!open)}>
            {open ? "Hide files" : "Show files"}
            <span className="sr-only"> of {artifact.name}</span>
          </Button>
        ) : null}
      </div>
      {open ? (
        <Suspense fallback={<Skeleton className="mt-3 h-40" label="Opening the files" />}>
          <ArtifactFiles run={run} artifact={artifact.id} name={artifact.name} />
        </Suspense>
      ) : null}
    </li>
  );
}
