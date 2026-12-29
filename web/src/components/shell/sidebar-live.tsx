"use client";
import { usePathname, useSearchParams } from "next/navigation";
import type { ReactNode } from "react";
import { StateGlyph } from "@/components/state";
import { CoreTicks } from "@/components/time/core-ticks";
import { Link } from "@/components/ui/link";
import { Skeleton } from "@/components/ui/skeleton";
import { clock } from "@/lib/format";
import { isAt } from "@/lib/nav";
import { runsHref } from "@/lib/routes";
import { cn } from "@/lib/utils";
import { useStanding } from "./live";

export const ROW =
  "relative flex h-7.5 w-full min-w-0 items-center gap-2.5 rounded-md px-2 text-left text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-offset-[-2px] aria-[current]:bg-accent aria-[current]:text-foreground pointer-coarse:h-10 rail:w-8";
/** Its words, which an icon alone goes without on the screen but not for a screen reader. */
export const WORDS = "min-w-0 flex-1 truncate rail:sr-only";

/** `covers`: also current on what lies under another address. */
export function PlaceLink({ href, tip, covers, children }: { href: string; tip: string; covers?: string; children: ReactNode }) {
  const path = usePathname();
  return (
    <Link href={href as "/"} data-tip={tip} aria-current={isAt(covers ?? href, path) ? "page" : undefined} className={ROW}>
      {children}
    </Link>
  );
}

const KINDS = {
  running: { tone: "text-live", say: "running" },
  stuck: { tone: "text-warn", say: "that will not start by themselves" },
  offline: { tone: "text-warn", say: "offline" },
};

/** What needs a look at a place. Nothing at zero. */
export function Count({ of }: { of: keyof typeof KINDS }) {
  const now = useStanding();
  const count = of === "running" ? now.running?.count : now[of];
  if (!count) return null;
  const { tone, say } = KINDS[of];
  return (
    <span className={cn("shrink-0 text-xs font-medium rail:absolute rail:top-1 rail:right-1 rail:size-1.5 rail:rounded-full rail:bg-current", tone)}>
      <span className="rail:sr-only">
        {count}
        {of === "running" && now.running?.more ? "+" : ""}
        <span className="sr-only"> {say}</span>
      </span>
    </span>
  );
}

export function Repositories() {
  const { repositories, more } = useStanding();
  const path = usePathname();
  const chosen = useSearchParams().get("repository");
  if (!repositories.length) return null;
  return (
    <Group>
      {repositories.map(({ name, full, branch, state, usual_ms }) => (
        <li key={full}>
          <Link href={runsHref({ repository: full })} data-tip={full} title={full} aria-current={path === "/runs" && chosen === full ? "page" : undefined} className={ROW}>
            <span className="flex w-4 shrink-0 justify-center">
              {state ? <StateGlyph state={state} label={`${branch ?? "Newest run"}: ${WORD[state] ?? state}`} /> : <span className="size-1 rounded-full bg-trace-dim" />}
            </span>
            <span className={WORDS}>{name}</span>
            {usual_ms === null ? null : (
              <span className="shrink-0 text-xs text-faint rail:hidden">
                <span className="sr-only">usually </span>
                {clock(usual_ms)}
              </span>
            )}
          </Link>
        </li>
      ))}
      {more ? (
        <li className="rail:hidden">
          <Link href="/runs" className={cn(ROW, "text-faint")}>
            <span className="w-4 shrink-0" />
            <span className={WORDS}>All repositories</span>
          </Link>
        </li>
      ) : null}
    </Group>
  );
}

const WORD: Record<string, string> = { passed: "passed", allowed_failure: "passed, with allowed failures", failed: "failed", timed_out: "timed out", infra_failed: "infrastructure failed", canceled: "canceled", skipped: "skipped" };

const Group = ({ children }: { children: ReactNode }) => (
  <div>
    <h2 className="flex h-7.5 items-center px-2 text-xs text-faint rail:sr-only">Repositories</h2>
    <ul aria-label="Repositories" className="flex flex-col rail:border-t rail:pt-2">{children}</ul>
  </div>
);

export const RepositoriesSoon = () => (
  <Group>
    {[52, 76, 44, 64, 58].map((width) => (
      <li key={width} aria-hidden="true" className="flex h-7.5 items-center gap-2.5 px-2">
        <span className="flex w-4 justify-center">
          <Skeleton className="size-3" />
        </span>
        <span className="rail:hidden" style={{ width }}>
          <Skeleton className="h-3 w-full" />
        </span>
      </li>
    ))}
  </Group>
);

/** `every`: a platform administrator reads what all organizations use, everybody else what their own do. */
export function Cores({ every }: { every: boolean }) {
  const { cores } = useStanding();
  if (!cores) return null;
  return (
    <Link href="/workers" title={every ? "Every organization counts here" : undefined} className="flex flex-col gap-2 rounded-md px-2 py-2 text-xs text-muted-foreground transition-colors hover:bg-accent focus-visible:outline-offset-[-2px] rail:hidden">
      <span className="flex justify-between">
        <span>{every ? "Cores busy" : "Cores you use"}</span>
        <span className="text-foreground">
          {cores.busy.toLocaleString("en")} <span className="text-faint">of {cores.all.toLocaleString("en")}</span>
        </span>
      </span>
      <CoreTicks cores={cores.all} busy={cores.busy} className="h-2" />
    </Link>
  );
}
