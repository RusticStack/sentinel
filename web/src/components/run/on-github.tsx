import type { GithubCheck } from "@/api/types";
import { StateGlyph } from "@/components/state";
import { ExternalLinkIcon } from "@/components/ui/icons";
import { clock, words } from "@/lib/format";
import { stateLabel } from "@/lib/states";
import { Section } from "./section";

/** The most that the controller keeps of one commit. */
const MOST = 100;

/** GitHub's conclusions as our states. One that is not here is shown by its own word, and never as passed. */
const ENDS: Record<string, [glyph: string, name?: string]> = {
  success: ["passed"],
  failure: ["failed"],
  startup_failure: ["failed", "Could not start"],
  timed_out: ["timed_out"],
  cancelled: ["canceled"],
  skipped: ["skipped"],
  neutral: ["skipped", "Neutral"],
};

function endOf({ status, conclusion }: GithubCheck): [glyph: string, name: string] {
  // GitHub says when a check begins and when it ends, and nothing between.
  if (status !== "completed" || conclusion === null) return ["queued", "Not finished"];
  const [glyph, name] = ENDS[conclusion] ?? ["warning", stateLabel(words(conclusion))];
  return [glyph, name ?? stateLabel(glyph)];
}

/** What other Apps report of the same commit. It is beside the run and not a part of it. */
export function OnGithub({ checks }: { checks: GithubCheck[] }) {
  if (!checks.length) return null;
  return (
    <Section id="on-github" title="Also on GitHub" lead={`Checks of this commit that Sentinel did not run${checks.length < MOST ? "" : `. Only the first ${MOST} are kept`}`} className="border-t">
      <ul className="border-t">
        {checks.map((check, at) => {
          const [glyph, end] = endOf(check);
          const took = check.started_ms === null || check.completed_ms === null ? null : check.completed_ms - check.started_ms;
          const row = (
            <>
              <StateGlyph state={glyph} size={12} />
              <span className="min-w-0 flex-1 truncate" title={check.name}>
                {check.name}
              </span>
              <span className="max-w-[30%] shrink-0 truncate text-muted-foreground max-md:hidden" title={check.app}>
                {check.app}
              </span>
              <span className="w-28 shrink-0 truncate text-right text-muted-foreground md:text-left">{end}</span>
              <span className="w-12 shrink-0 text-right text-muted-foreground tabular-nums">{took === null || took < 0 ? null : clock(took)}</span>
              {check.url ? <ExternalLinkIcon className="size-3 text-faint" /> : <span className="w-3 shrink-0" />}
            </>
          );
          const look = "flex min-h-8 items-center gap-2.5 px-(--gutter) text-xs pointer-coarse:min-h-11";
          return (
            <li key={at}>
              {check.url ? (
                <a href={check.url} target="_blank" rel="noreferrer" className={`${look} -outline-offset-2! transition-colors hover:bg-muted`}>
                  {row}
                </a>
              ) : (
                <div className={look}>{row}</div>
              )}
            </li>
          );
        })}
      </ul>
    </Section>
  );
}
