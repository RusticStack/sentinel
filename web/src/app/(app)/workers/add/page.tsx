import type { Metadata } from "next";
import type { Enrollments, Pools, WorkerSetup } from "@/api/administration";
import type { Queue } from "@/api/work";
import { Load, Problem, sentence } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { Section } from "@/components/page/section";
import { TopBar } from "@/components/shell/top-bar";
import { AddWorker, Unused } from "@/features/workers/add";
import { workersHref } from "@/lib/places";
import { read, required, session } from "@/server/controller";
import { platformOnly } from "@/server/organizations";

export const metadata: Metadata = { title: "Add a worker" };

/** They only help to answer a question, so somebody in many organizations does not wait for all of them. */
const MOST_QUEUES = 8;

export default async function AddWorkerPage() {
  await platformOnly();
  const current = await session();
  const organizations = current.ok ? current.value.tenants.map(({ slug }) => slug) : [];
  const [setup, pools, enrollments, ...queues] = await Promise.all([
    read<WorkerSetup>("/api/v1/admin/worker-setup").then(required),
    read<Pools>("/api/v1/admin/pools"),
    read<Enrollments>("/api/v1/admin/worker-enrollments?limit=100"),
    ...organizations.slice(0, MOST_QUEUES).map((slug) => read<Queue>(`/api/v1/queue?tenant=${encodeURIComponent(slug)}`)),
  ]);
  const wanted = queues.some((queue) => queue.ok && queue.value.jobs.some(({ reason }) => reason.labels?.includes("egress")));
  const unused = enrollments.ok ? enrollments.value.enrollments.filter(({ state }) => state === "waiting" || state === "installing") : [];
  const known = pools.ok ? pools.value.pools : [];
  const given = enrollments.ok ? (
    unused.length ? (
      <Section title="Commands not used yet" aside="Each can still add one machine">
        <Unused enrollments={unused} pools={known} />
      </Section>
    ) : null
  ) : (
    <Problem fault={enrollments.error} what="the commands that are not used yet" />
  );
  return (
    <>
      <TopBar trail={[{ label: "Workers", href: workersHref() }]} page="Add" />
      <Load of={setup} what="whether machines can be added">
        {(value) =>
          value.ready ? (
            <Load of={pools} what="the pools">
              {({ pools: all }) => (
                <AddWorker setup={value} wanted={wanted} pools={all.filter(({ active }) => active)} organizations={organizations} unused={given}>
                  {value.private ? null : <PrivateNetwork {...value} />}
                </AddWorker>
              )}
            </Load>
          ) : (
            <NotReady {...value} />
          )
        }
      </Load>
    </>
  );
}

const NETWORKS: Record<string, string> = { tailscale: "Tailscale", wireguard: "WireGuard", private: "Private network" };

/** The controller can keep its port off the internet; which address it uses is set where it runs. */
function PrivateNetwork({ addresses = [], listen }: WorkerSetup) {
  const own = addresses.filter(({ network }) => network !== "public");
  const port = listen?.match(/:(\d+)$/)?.[1];
  if (!own.length || !port) return null;
  return (
    <details className="border-t px-(--gutter) py-3">
      <summary className="w-fit text-muted-foreground hover:text-foreground">Keep the port off the internet</summary>
      <p className="mt-2 max-w-[72ch] text-muted-foreground">The controller is also on a private network. To let workers connect only there, put one of these lines into its server.toml, then restart sentinel-server. Every worker has to be on that network.</p>
      <ul className="mt-3 flex flex-col gap-2">
        {own.map(({ address, interface: name, network }) => (
          <li key={address} className="flex flex-wrap items-baseline gap-x-3">
            <code className="font-mono text-xs break-all">{`listen = "${address.includes(":") ? `[${address}]` : address}:${port}"`}</code>
            <span className="text-xs text-faint">
              {NETWORKS[network]}, {name}
            </span>
          </li>
        ))}
      </ul>
    </details>
  );
}

function NotReady(setup: WorkerSetup) {
  return (
    <>
      <PageHead title="The controller is not ready for workers" facts="Somebody with access to its machine has to change its configuration and restart it. Until then no machine can be added." />
      <ul aria-label="What to change" className="border-t">
        {setup.problems.map(({ code, message }) => (
          <li key={code} className="not-first:border-t px-(--gutter) py-3">
            {sentence(message)}
          </li>
        ))}
      </ul>
      <PrivateNetwork {...setup} />
    </>
  );
}
