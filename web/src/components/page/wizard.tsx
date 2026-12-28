import type { ReactNode } from "react";
import { cn } from "@/lib/utils";
import { PhaseTitle } from "./phase";

/** One question after the other. `steps` are the names of all of them; the finished ones lead back. */
export function Wizard({ steps, at, onBack, title, lead, children }: { steps: string[]; at: number; onBack?: (step: number) => void; title: string; lead?: ReactNode; children: ReactNode }) {
  return (
    <div className="max-w-140 px-(--gutter) pt-5 pb-6">
      <p className="mb-2 text-xs text-muted-foreground sm:sr-only">
        {at + 1} of {steps.length}, <span className="text-foreground">{steps[at]}</span>
      </p>
      <ol aria-label="Steps" className="grid auto-cols-fr grid-flow-col gap-1 text-xs">
        {steps.map((step, i) => (
          <li key={step} aria-current={i === at ? "step" : undefined} className={cn("border-t-2 whitespace-nowrap", i <= at ? "border-foreground" : "border-trace-dim", i === at ? "text-foreground" : "text-muted-foreground")}>
            {onBack && i < at ? (
              <button type="button" className="hidden min-h-7 transition-colors hover:text-foreground hover:underline sm:block" onClick={() => onBack(i)}>
                {step}
              </button>
            ) : (
              <span className="hidden min-h-7 items-center sm:flex">{step}</span>
            )}
          </li>
        ))}
      </ol>
      <PhaseTitle className="mt-4">{title}</PhaseTitle>
      {lead ? <div className="mt-1 text-muted-foreground">{lead}</div> : null}
      <div className="mt-5 flex flex-col gap-5">{children}</div>
    </div>
  );
}
