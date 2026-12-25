import type { Metadata } from "next";
import { notFound } from "next/navigation";
import type { Host } from "@/api/administration";
import { DrainAndRemove, PolicyForm } from "@/features/workers/controls";
import { type Machine, loadOf } from "@/features/workers/machines";
import { Standing } from "@/features/workers/parts";
import { KeepCurrent } from "@/features/feed/keep-current";
import { cores } from "@/lib/amounts";
import { bytes, duration, NONE, shortId } from "@/lib/format";
import { workersHref } from "@/lib/places";
import { session } from "@/server/controller";
import { machinesOf } from "@/server/machines";
import { Callout } from "@/ui/callout";
import { Copy } from "@/ui/copy";
import { Problem } from "@/ui/load";
import { Meter } from "@/ui/meter";
import { Fact, Facts, Page, Part } from "@/ui/page";
import { Ago } from "@/ui/time";

export const metadata: Metadata = { title: "Worker" };

const ISOLATION: Record<string, string> = { container: "Containers", microvm: "microVMs", native: "None (runs on the machine itself)" };

export default async function WorkerPage({ params }: PageProps<"/workers/[id]">) {
  const [{ id }, current] = await Promise.all([params, session()]);
  if (!current.ok) return null; // The frame says why.
  const { machines, failed, upgrade } = await machinesOf(current.value.tenants.map(({ slug }) => slug), true);
  const machine = machines.find((each) => each.id === id);
  const trail = [{ label: "Workers", href: workersHref() }];
  if (!machine) {
    if (!failed.length) notFound();
    return (
      <Page title="Worker" trail={trail}>
        <div className="mt-4 space-y-3">
          {failed.map(({ what, fault }) => (
            <Problem key={what} fault={fault} what={what} />
          ))}
        </div>
      </Page>
    );
  }
  const { host, work, name } = machine;
  return (
    <Page
      title={name}
      trail={trail}
      action={host ? <DrainAndRemove id={id} name={name} draining={work ? work.draining : null} removing={host.uninstall_requested_ms !== null} jobs={work?.held_attempts ?? null} /> : null}
    >
      <div className="mt-4 space-y-4">
        {failed.map(({ what, fault }) => (
          <Problem key={what} fault={fault} what={what} />
        ))}
        {host ? <Warnings host={host} upgrade={upgrade} /> : null}
        <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3">
          <Facts>
            <Fact label="State">
              <Standing machine={machine} />
            </Fact>
            <Fact label="Pool">
              {machine.pool}
              {machine.poolKind ? <span className="text-quiet"> ({machine.poolKind})</span> : null}
            </Fact>
            <Fact label="Processor">{machine.arch}</Fact>
            {host ? <Fact label="Isolation">{host.isolation.length ? host.isolation.map((kind) => ISOLATION[kind] ?? kind).join(", ") : "None reported"}</Fact> : null}
            <Fact label="Version">{machine.software ?? "Not reported"}</Fact>
            {work ? <Fact label="Link protocol">{work.protocol}</Fact> : null}
            {host?.source ? <Fact label="Connects from">{host.source}</Fact> : null}
            {host ? (
              <Fact label="Added">
                <Ago ms={host.enrolled_ms} />
              </Fact>
            ) : null}
            <Fact label="Worker">
              <code className="font-mono text-small">{shortId(id)}</code>
            </Fact>
          </Facts>
          <KeepCurrent label="Keep this page current" />
        </div>
      </div>
      <Load machine={machine} />
      {host ? (
        <Part
          title="Limits"
          lead="How much of the machine jobs may use. Lowering a limit stops new work at once and leaves running jobs alone. A limit above what the machine has changes nothing."
        >
          <PolicyForm id={id} name={name} approved={host.host.approved} />
        </Part>
      ) : null}
    </Page>
  );
}

function Warnings({ host, upgrade }: { host: Host; upgrade: string | null }) {
  const { over_cap: over } = host.host;
  const excess = [over.cpu_millis > 0 && cores(over.cpu_millis), over.memory_bytes > 0 && `${bytes(over.memory_bytes)} of memory`, over.disk_bytes > 0 && `${bytes(over.disk_bytes)} of disk`].filter(Boolean).join(", ");
  return (
    <>
      {host.uninstall_requested_ms ? (
        <Callout tone="warn" title="This worker is being removed.">
          <p>It finishes the jobs it has, then its identity is revoked and it leaves this list. To clean up the machine, run this on it:</p>
          <Command text="sudo sentinel-worker uninstall" what="the uninstall command" />
        </Callout>
      ) : null}
      {host.connected && !host.ready ? <Callout tone="warn" title="No job can run here.">The machine is connected, but cannot run jobs. The reason is on it: systemctl status sentinel-worker.</Callout> : null}
      {host.outdated && upgrade && !host.uninstall_requested_ms ? (
        <Callout tone="warn" title="Its version is not the controller's.">
          <p>To upgrade it, run this on the machine:</p>
          <Command text={upgrade} what="the upgrade command" />
        </Callout>
      ) : null}
      {over.over ? <Callout tone="warn" title="It holds more than its limits allow.">{`Running jobs are over by ${excess}. They go on, and nothing new starts here until they fit.`}</Callout> : null}
    </>
  );
}

const Command = ({ text, what }: { text: string; what: string }) => (
  <div className="mt-2 flex flex-wrap items-center gap-3">
    <code className="font-mono text-small">{text}</code>
    <Copy text={text} what={what} />
  </div>
);

function Load({ machine }: { machine: Machine }) {
  const { work } = machine;
  const { cpu, memory, disk } = loadOf(machine);
  return (
    <Part title="Load" lead="What its jobs have reserved, whichever organization they belong to.">
      <div className="grid grid-cols-[repeat(auto-fill,minmax(11rem,1fr))] gap-x-8 gap-y-4">
        {work ? <Amount label="Jobs">{work.held_attempts}</Amount> : null}
        <Amount label="CPU">{cpu ? <Meter value={cpu[0]} of={cpu[1]} label={`${cores(cpu[0]).replace(/ .*/, "")} of ${cores(cpu[1])}`} /> : "Not reported"}</Amount>
        <Amount label="Memory">{memory ? <Meter value={memory[0]} of={memory[1]} label={`${bytes(memory[0])} of ${bytes(memory[1])}`} /> : "Not reported"}</Amount>
        <Amount label="Scratch disk">{disk ? <Meter value={disk[0]} of={disk[1]} label={`${bytes(disk[0])} of ${bytes(disk[1])}`} /> : "None, or not reported"}</Amount>
      </div>
      {work ? (
        <div className="mt-5">
          <Facts>
            <Fact label="Labels">{work.labels.length ? work.labels.join(", ") : "None"}</Fact>
            <Fact label="Caches it holds">{bytes(work.cache_bytes)}</Fact>
            {(work.host_workers ?? 1) > 1 ? <Fact label="Workers on this machine">{work.host_workers}</Fact> : null}
            {work.transport ? (
              <>
                <Fact label="Round trip">{work.transport.rtt_ns ? duration(work.transport.rtt_ns / 1e6) : NONE}</Fact>
                <Fact label="Reconnects">{work.transport.reconnects}</Fact>
                <Fact label="Received / sent">
                  {bytes(work.transport.bytes_in)} / {bytes(work.transport.bytes_out)}
                </Fact>
              </>
            ) : null}
          </Facts>
        </div>
      ) : (
        <p className="mt-4 max-w-prose text-quiet">Its jobs, labels and drain state can be read by members of an organization that may use it.</p>
      )}
    </Part>
  );
}

function Amount({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <h3 className="text-small text-quiet">{label}</h3>
      {children}
    </div>
  );
}
