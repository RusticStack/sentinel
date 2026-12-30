import type { GithubCheck } from "@/api/types";
import { useOverTime } from "@/lib/clock";
import { GithubChecks } from "./github-checks";
import { MISSED_AFTER_MS } from "./github-end";
import { Section } from "./section";

/** The most that the controller keeps of one commit. */
const MOST = 100;

/** What other Apps report of the same commit. It is beside the run and not a part of it. */
export function OnGithub({ checks }: { checks: GithubCheck[] }) {
  const open = checks.filter(({ status }) => status !== "completed");
  // It changes when another one has been open for too long, and the page needs no clock before that.
  const now = useOverTime((at) => Math.max(0, ...open.flatMap(({ started_ms }) => (started_ms !== null && at - started_ms >= MISSED_AFTER_MS ? [started_ms + MISSED_AFTER_MS] : []))), open.length > 0);
  if (!checks.length) return null;
  return (
    <Section id="on-github" title="Also on GitHub" lead={`Checks of this commit that Sentinel did not run${checks.length < MOST ? "" : `. Only the first ${MOST} are kept`}`} className="border-t">
      <GithubChecks checks={checks} now={now} />
    </Section>
  );
}
