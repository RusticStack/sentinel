import type { Unstarted } from "@/api/types";
import { Ago, At } from "@/components/time/elapsed";
import { TriangleAlertIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { outcomeOf, waitsFor } from "@/features/organization/source-words";
import { refName } from "@/lib/format";
import { repositoryHref } from "@/lib/routes";

/** The push somebody looks for among the runs and does not find, with why. `BranchStanding` keeps it current. */
export function Unstarted({ id, of, admin }: { id: string; of: Unstarted; admin: boolean }) {
  const { event, ref, subject, reason, detail, received_ms, next_attempt_ms } = of;
  const pull = /^refs\/pull\/(\d+)\//.exec(ref ?? "")?.[1];
  const what = event.startsWith("pull_request") ? "pull request" : "push";
  return (
    <section aria-label="What did not start" className="flex items-start gap-2.5 border-b bg-warn-tint px-(--gutter) py-3">
      <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warn" />
      <div className="max-w-[96ch] min-w-0">
        <p>
          <strong className="font-medium">{next_attempt_ms ? `A ${what} has not started yet.` : `A ${what} started no run: ${outcomeOf({ state: "failed", reason }).toLowerCase()}.`}</strong>{" "}
          <span className="break-words text-muted-foreground">
            {subject ? `“${subject}”` : null} {pull ? `#${pull}` : ref ? `on ${refName(ref)}` : null}, <Ago ms={received_ms} />.
          </span>
        </p>
        {detail ? <p className="mt-1 font-mono text-xs leading-5 break-words whitespace-pre-wrap [font-size-adjust:ch-width_0.6]">{detail}</p> : null}
        {next_attempt_ms ? (
          <p className="mt-1 text-muted-foreground">
            It is tried again <At ms={next_attempt_ms} />. {waitsFor(detail)}
          </p>
        ) : admin ? (
          <p className="mt-1 text-muted-foreground">
            <Link href={repositoryHref(id, "settings")} className="underline decoration-line-strong hover:text-foreground">
              See everything that came
            </Link>
          </p>
        ) : null}
      </div>
    </section>
  );
}
