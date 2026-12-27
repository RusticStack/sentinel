"use client";
import { lazy, type ReactNode, Suspense, useState } from "react";
import { useChange, why } from "@/components/form/use-change";
import { CopyIcon, PlayIcon, SquareIcon, Trash2Icon } from "@/components/ui/icons";
import type { MenuEntry } from "@/components/ui/menu-button";
import { count } from "@/lib/format";
import { toast } from "@/components/form/messages";
import { type Machine, standingOf } from "./machines";

const Confirm = lazy(() => import("@/components/form/confirm"));

/**
 * What a platform administrator does with a worker. `changed` is called once something was. `dialog` belongs into the
 * page beside what asks.
 */
export function useWorkerActions(changed: () => void): { busy: string | null; drain: (machine: Machine) => void; entriesOf: (machine: Machine, upgrade: string | null, drained?: "beside") => MenuEntry[]; remove: (machine: Pick<Machine, "id" | "name" | "work">) => void; dialog: ReactNode } {
  const { busy, send, press } = useChange();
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

  const jobs = asking?.work?.held_attempts;
  const dialog = asking ? (
    <Suspense fallback={null}>
      <Confirm
        title={`Remove ${asking.name}?`}
        action="Remove worker"
        onConfirm={async () => {
          const result = await send("remove", `/api/v1/admin/workers/${asking.id}/uninstall`, { body: {} }, `${asking.name} is being removed.`);
          if (result.ok) changed();
          return result.ok ? null : why(result.error);
        }}
        onClose={() => setAsking(null)}
      >
        <p>
          It gets no new jobs from now on. {jobs ? `The ${count(jobs, "job")} it has ${jobs === 1 ? "is" : "are"} finished first.` : "Jobs it still has are finished first."} Then its identity is revoked for good: to come back, it has to be added again.
        </p>
        <p>
          Its files stay on the machine until you run there: <code className="font-mono text-xs">sudo sentinel-worker uninstall</code>
        </p>
      </Confirm>
    </Suspense>
  ) : null;
  return { busy, drain, entriesOf, remove: setAsking, dialog };
}
