import { cn } from "@/lib/utils";
import { lookOf, stateLabel, TONE } from "@/lib/states";

const ARC = 2 * Math.PI * 5.25;
const RING = <circle cx="7" cy="7" r="5.25" />;

/**
 * The mark of a state: 14 px, and no two share an outline, so it reads without its colour. `state` is the API's own
 * word, or `warning` for a finding. It is hidden from assistive technology unless `label` is set, because the word
 * mostly stands beside it.
 */
export function StateGlyph({ state, progress, size = 14, label, className }: { state: string; /** Of something running: the share of its usual time. Without one the ring is full. */ progress?: number | null; size?: number; label?: boolean | string; className?: string }) {
  const look = state === "warning" ? "warning" : lookOf(state);
  const name = typeof label === "string" ? label : stateLabel(state);
  return (
    <svg
      viewBox="0 0 14 14"
      width={size}
      height={size}
      fill="none"
      stroke="currentColor"
      strokeWidth="1.5"
      strokeLinecap="round"
      strokeLinejoin="round"
      {...(label ? { role: "img", "aria-label": name } : { "aria-hidden": true })}
      className={cn("shrink-0", TONE[look], className)}
    >
      {look === "waiting" ? <circle cx="7" cy="7" r="1.75" fill="currentColor" stroke="none" /> : null}
      {look === "approval" ? (
        <>
          {RING}
          <path d="M5.6 4.9v4.2M8.4 4.9v4.2" />
        </>
      ) : null}
      {look === "queued" ? <circle cx="7" cy="7" r="5.25" strokeDasharray="0.1 3.2" /> : null}
      {look === "preparing" ? <circle cx="7" cy="7" r="5.25" strokeDasharray="4 4.25" strokeLinecap="butt" className="prepare" /> : null}
      {look === "running" ? <Dial share={progress ?? 1} /> : null}
      {look === "passed" ? <path d="M2.75 7.4 5.6 10.25 11.25 4" /> : null}
      {look === "failed" || look === "timed-out" ? (
        <>
          <rect x="0.75" y="0.75" width="12.5" height="12.5" rx="2.5" fill="currentColor" stroke="none" />
          <path d={look === "failed" ? "m4.6 4.6 4.8 4.8m0-4.8-4.8 4.8" : "M7 3.8V7l2.2 1.6"} className="stroke-on-fail" />
        </>
      ) : null}
      {look === "allowed" ? (
        <>
          <rect x="1.5" y="1.5" width="11" height="11" rx="2.5" />
          <path d="m5 5 4 4m0-4-4 4" />
        </>
      ) : null}
      {look === "infra" ? (
        <>
          <path d="M7 1.6 12.9 12H1.1Z" fill="currentColor" />
          <path d="M7 5.4v2.8M7 10.2v.01" className="stroke-background" />
        </>
      ) : null}
      {look === "canceled" ? (
        <>
          {RING}
          <path d="m3.4 10.6 7.2-7.2" />
        </>
      ) : null}
      {look === "skipped" ? <path d="M3.5 7h7" /> : null}
      {look === "warning" ? (
        <>
          <path d="M7 1.9 12.6 11.9H1.4Z" />
          <path d="M7 5.8v2.6M7 10.1v.01" />
        </>
      ) : null}
    </svg>
  );
}

function Dial({ share }: { share: number }) {
  return (
    <>
      <circle cx="7" cy="7" r="5.25" opacity="0.28" />
      <circle cx="7" cy="7" r="5.25" strokeLinecap="butt" strokeWidth="2" transform="rotate(-90 7 7)" strokeDasharray={`${(Math.min(1, Math.max(0.04, share)) * ARC).toFixed(2)} 99`} suppressHydrationWarning />
      <circle cx="7" cy="7" r="1.25" fill="currentColor" stroke="none" />
    </>
  );
}

/** The word of a state, in its colour. `children` says it another way: "Waits for build". */
export function StateWord({ state, className, children }: { state: string; className?: string; children?: React.ReactNode }) {
  return <span className={cn("font-medium", TONE[state === "warning" ? "warning" : lookOf(state)], className)}>{children ?? stateLabel(state)}</span>;
}
