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
export function useWorkerActions(changed: () => void): { busy: string | null; drain: (machine: Machine) => void; entriesOf: (machine: Machine, upgrade: string | null, drained?: "beside") => MenuEntry[]; remove: (machine: Pick<Machine, "id" | "name" | "work">) => void; dialog: ReactNode } {
  const { busy, press } = useChange();
  const [asking, setAsking] = useState<Pick<Machine, "id" | "name" | "work"> | null>(null);

  function drain({ id, name, work }: Machine) {
    const on = !work?.draining;
    void press(id, `/api/v1/workers/${id}/${on ? "drain" : "undrain"}`, { body: {} }, on ? `${name} takes no new jobs.` : `${name} takes jobs again.`, on ? `${name} still takes jobs.` : `${name} is still draining.`).then((done) => done && changed());
  }

  /** `beside`: the page has a button for draining. */
  function entriesOf(machine: Machine, upgrade: string | null, drained?: "beside"): MenuEntry[] {
    const removing = standingOf(machine) === "removing";
    return [
      ...(removing || drained || !machine.work ? [] : [{ label: machine.work.draining ? "Take jobs again" : "Drain", icon: machine.work.draining ? <PlayIcon /> : <SquareIcon />, onSelect: () => drain(machine) }]),
      ...(machine.host?.outdated && upgrade
        ? [{ label: "Copy the upgrade command", icon: <CopyIcon />, onSelect: () => navigator.clipboard.writeText(upgrade).then(() => toast("done", `Copied. Run it on ${machine.name}.`), () => toast("failed", "The browser did not allow copying.")) }]
        : []),
      ...(removing ? [] : [...(drained && !machine.host?.outdated ? [] : ["separator" as const]), { label: "Remove", icon: <Trash2Icon />, danger: true, onSelect: () => setAsking(machine) }]),
    ];
  }

  const dialog = asking ? (
    <Suspense fallback={null}>
      <Removal of={asking} onRemoved={changed} onClose={() => setAsking(null)} />
    </Suspense>
  ) : null;
  return { busy, drain, entriesOf, remove: setAsking, dialog };
}
