import type { CleanupPreview } from "@/api/administration";
import { bytes, count, utc } from "@/lib/format";

/** Named in a dialog, the largest first. */
const NAMED = 4;

export const inRuns = ({ kind, bytes: size, runs }: CleanupPreview) => `${kind === "artifacts" ? "Up to " : ""}${bytes(size)} in ${count(runs, "run")}`;

/** `everybody`: the parts are organizations. */
export function Goes({ everybody, ...preview }: CleanupPreview & { everybody?: boolean }) {
  const { kind, items, pinned, oldest_ms, newest_ms, repos, more_repos } = preview;
  const stays = pinned ? `${count(pinned, kind === "logs" ? "log" : "artifact")} ${pinned === 1 ? "stays" : "stay"}, because ${kind === "logs" ? "the run has a pinned artifact" : "of a pin"}.` : null;
  if (!items) return <p className="text-muted-foreground">Nothing is that old. {stays}</p>;
  const rest = more_repos + Math.max(0, repos.length - NAMED);
  return (
    <div className="flex flex-col gap-2">
      <p className="text-xl">{inRuns(preview)}</p>
      <p className="text-muted-foreground">
        {count(items, kind === "logs" ? "log" : "artifact")}
        {oldest_ms !== null && newest_ms !== null ? `, from ${utc(oldest_ms)} to ${utc(newest_ms)}` : ""}. {stays}
      </p>
      <ul aria-label={everybody ? "By organization" : "By repository"} className="flex flex-col gap-1">
        {repos.slice(0, NAMED).map(({ name, bytes: size }) => (
          <li key={name} className="flex justify-between gap-6">
            <span title={name} className="truncate">
              {name}
            </span>
            <span className="shrink-0">{bytes(size)}</span>
          </li>
        ))}
        {rest ? <li className="text-muted-foreground">And {everybody ? count(rest, "more organization") : count(rest, "more repository", "more repositories")}</li> : null}
      </ul>
    </div>
  );
}
