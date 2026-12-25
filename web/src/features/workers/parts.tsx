import { cores } from "@/lib/amounts";
import { bytes } from "@/lib/format";
import { Meter } from "@/ui/meter";
import { StateMark } from "@/ui/state";
import { Ago } from "@/ui/time";
import { type Machine, loadOf, standingOf } from "./machines";

const LOOK = {
  ready: { mark: "passed", text: "Ready" },
  unfit: { mark: "infra_failed", text: "Cannot run jobs" },
  draining: { mark: "skipped", text: "Draining" },
  removing: { mark: "canceled", text: "Being removed" },
  offline: { mark: "infra_failed", text: "Offline" },
} as const;

export function Standing({ machine }: { machine: Machine }) {
  const standing = standingOf(machine);
  const { mark, text } = LOOK[standing];
  return (
    <span className="inline-flex items-start gap-1.5">
      <StateMark state={mark} className="mt-1 size-4" />
      <span>
        {text}
        {standing === "offline" ? <span className="block text-small text-quiet">{machine.last_seen_ms ? <>last seen <Ago ms={machine.last_seen_ms} /></> : "never seen"}</span> : null}
      </span>
    </span>
  );
}

export const Cpu = ({ machine }: { machine: Machine }) => {
  const { cpu } = loadOf(machine);
  return cpu ? <Meter value={cpu[0]} of={cpu[1]} label={`${cores(cpu[0]).replace(/ .*/, "")} of ${cores(cpu[1])}`} /> : <span className="text-quiet">not reported</span>;
};

export const Memory = ({ machine }: { machine: Machine }) => {
  const { memory } = loadOf(machine);
  return memory ? <Meter value={memory[0]} of={memory[1]} label={`${bytes(memory[0])} of ${bytes(memory[1])}`} /> : <span className="text-quiet">not reported</span>;
};
