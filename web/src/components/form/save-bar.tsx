"use client";
import type { ReactNode } from "react";
import { Button } from "@/components/ui/button";
import { BusyButton } from "./busy-button";
import { FormProblem } from "./form-problem";

interface SaveBarProps {
  /** "Save limits": the button says what is saved. */
  action: string;
  changed: boolean;
  busy: boolean;
  onDiscard: () => void;
  /** What saving does to what is there already. */
  effect?: ReactNode;
  problem?: ReactNode;
}

/** The end of a settings form. It stays in sight for as long as something is changed. */
export function SaveBar({ action, changed, busy, onDiscard, effect, problem }: SaveBarProps) {
  return (
    <div className={`flex flex-wrap items-center gap-x-2 gap-y-2 border-t bg-background px-(--gutter) py-3 ${changed ? "sticky bottom-0 z-10 md:bottom-2" : ""}`}>
      <BusyButton type="submit" variant={changed ? "primary" : "secondary"} busy={busy} disabled={!changed}>
        {busy ? "Saving…" : action}
      </BusyButton>
      {changed ? (
        <Button variant="ghost" onClick={onDiscard}>
          Discard
        </Button>
      ) : null}
      <div className="min-w-0 sm:ml-auto">{problem ? <FormProblem>{problem}</FormProblem> : changed && effect ? <p className="text-xs text-warn">{effect}</p> : null}</div>
    </div>
  );
}
