import type { ReactNode } from "react";
import { Ago } from "@/components/time/elapsed";
import { Link } from "@/components/ui/link";
import { count } from "@/lib/format";
import { runHref } from "@/lib/routes";
import { cn } from "@/lib/utils";
import { type Machine, type Standing, standingOf } from "./machines";
import type { Past } from "./past";

const NAMES: Record<Standing, string> = { ready: "Connected", draining: "Draining", removing: "Being removed", offline: "Offline", unfit: "Cannot run jobs", "held-off": "Held off" };

/** A machine's own mark, a case with its light: no state of a job looks like it. */
export function MachineMark({ of }: { of: Machine }) {
  const standing = standingOf(of);
  const off = standing === "offline";
  const tone = off || standing === "unfit" || standing === "held-off" ? "text-warn" : standing === "ready" ? "text-foreground" : "text-muted-foreground";
  return (
    <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="1.5" role="img" aria-label={NAMES[standing]} className={cn("size-4 shrink-0", tone)}>
      <rect x="1.75" y="3.75" width="12.5" height="8.5" rx="1.5" strokeDasharray={off ? "2.2 2.2" : undefined} />
      {off ? null : standing === "unfit" ? <path d="m5.5 5.8 5 4.4m0-4.4-5 4.4" /> : standing === "ready" ? <circle cx="11" cy="8" r="1.5" fill="currentColor" stroke="none" className="text-pass" /> : <path d={standing === "held-off" ? "M6.25 6v4m3.5-4v4" : "M4.5 8h7"} />}
    </svg>
  );
}

/** Nobody else sees more than their own organizations here, so whoever does is told. */
export const EverythingShown = () => <span className="block text-xs">Administrator's view: every organization counts here.</span>;

/** What a machine does now, in a few words. */
export function Doing({ of, past }: { of: Machine; past?: Past }): ReactNode {
  const { work, last_seen_ms } = of;
  const jobs = work?.held_attempts ?? 0;
  const left = `, ${jobs ? count(jobs, "job") : "no job"} left`;
  switch (standingOf(of)) {
    case "offline":
      return <span className="text-warn">{last_seen_ms === null ? "Has never connected" : <>Offline, last seen <Ago ms={last_seen_ms} /></>}</span>;
    case "unfit":
      return <span className="text-warn">Connected, but cannot run jobs</span>;
    case "held-off":
      return <span className="text-warn">Held off, lost several jobs{jobs ? left : ""}</span>;
    case "removing":
      return `Being removed${left}`;
    case "draining":
      return `Draining${left}`;
    case "ready": {
      if (!work) return <span className="text-faint">Jobs not shown to you</span>;
      const known = past?.now ?? [];
      if (!known.length) return jobs ? count(jobs, "job") : <span className="text-faint">{of.host ? "Idle" : "No job"}</span>;
      const more = Math.max(0, known.length - 2);
      const others = of.host ? (past?.others ?? 0) : 0;
      return (
        <>
          {known.slice(0, 2).map(({ name, repository, run }, i) => (
            <span key={i}>
              {i ? ", " : ""}
              <Link href={runHref(run)} title={`${name} of ${repository}`} className="hover:text-foreground hover:underline">
                {name}
              </Link>
            </span>
          ))}
          {more ? ` and ${more} more` : ""}
          {others ? `, ${count(others, "job")} of other organizations` : ""}
        </>
      );
    }
  }
}
