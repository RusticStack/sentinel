"use client";
import { lazy, type ReactNode, Suspense, useState } from "react";
import { useChange } from "@/components/form/use-change";
import { CopyIcon, PlayIcon, SquareIcon, Trash2Icon } from "@/components/ui/icons";
import type { MenuEntry } from "@/components/ui/menu-button";
import { toast } from "@/components/form/messages";
import { type Machine, standingOf } from "./machines";

const Removal = lazy(() => import("./removal"));

/**
 * What a platform administrator does with a worker. `changed` is called once something was. `dialog` belongs into the
 * page beside what asks.
 */
export function useWorkerActions(changed: () => void): { busy: string | null; drain: (machine: Machine, on: boolean) => void; entriesOf: (machine: Machine, upgrade: string | null, drained?: "beside") => MenuEntry[]; remove: (machine: Pick<Machine, "id" | "name" | "work">) => void; dialog: ReactNode } {
  const { busy, press } = useChange();
  const [asking, setAsking] = useState<Pick<Machine, "id" | "name" | "work"> | null>(null);

  function drain({ id, name, work }: Machine, on: boolean) {
    void press(id, `/api/v1/workers/${id}/${on ? "drain" : "undrain"}`, { body: {} }, on ? `${name} takes no new jobs.` : `${name} takes jobs again.`, on ? `${name} still takes jobs.` : `${name} is still ${work?.draining ? "draining" : "held off"}.`).then((done) => done && changed());
  }

  /** `beside`: the page has a button for the first of them. */
  function entriesOf(machine: Machine, upgrade: string | null, drained?: "beside"): MenuEntry[] {
    const standing = standingOf(machine);
    const removing = standing === "removing";
    const [again, stop] = [
      { label: "Take jobs again", icon: <PlayIcon />, onSelect: () => drain(machine, false) },
      { label: "Drain", icon: <SquareIcon />, onSelect: () => drain(machine, true) },
    ];
    const both = machine.work?.held_off_until_ms && !machine.work.draining ? [again, stop] : [machine.work?.draining ? again : stop];
    const shown = removing || !machine.work ? [] : drained ? both.slice(1) : both;
    return [
      ...shown,
      ...(machine.host?.outdated && upgrade
        ? [{ label: "Copy the upgrade command", icon: <CopyIcon />, onSelect: () => navigator.clipboard.writeText(upgrade).then(() => toast("done", `Copied. Run it on ${machine.name}.`), () => toast("failed", "The browser did not allow copying.")) }]
        : []),
      ...(removing ? [] : [...(shown.length || (machine.host?.outdated && upgrade) ? ["separator" as const] : []), { label: "Remove", icon: <Trash2Icon />, danger: true, onSelect: () => setAsking(machine) }]),
    ];
  }

  const dialog = asking ? (
    <Suspense fallback={null}>
      <Removal of={asking} onRemoved={changed} onClose={() => setAsking(null)} />
    </Suspense>
  ) : null;
  return { busy, drain, entriesOf, remove: setAsking, dialog };
}
