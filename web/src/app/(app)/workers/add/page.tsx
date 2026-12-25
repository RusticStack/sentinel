import type { Metadata } from "next";
import type { Enrollments, Pools, WorkerSetup } from "@/api/administration";
import { AddWorker, Unused } from "@/features/workers/add";
import { platformHref, workersHref } from "@/lib/places";
import { read, required } from "@/server/controller";
import { platformOnly } from "@/server/organizations";
import { buttonLook } from "@/ui/button";
import { Link } from "@/ui/link";
import { Load, sentence } from "@/ui/load";
import { Page, Part } from "@/ui/page";

export const metadata: Metadata = { title: "Add worker" };

export default async function AddWorkerPage() {
  await platformOnly();
  const [setup, pools, enrollments] = await Promise.all([
    read<WorkerSetup>("/api/v1/admin/worker-setup").then(required),
    read<Pools>("/api/v1/admin/pools"),
    read<Enrollments>("/api/v1/admin/worker-enrollments?limit=100"),
  ]);
  return (
    <Page title="Add worker" trail={[{ label: "Workers", href: workersHref() }]}>
      <div className="mt-4 space-y-4">
        <Load of={setup} what="whether machines can be added">
          {(value) =>
            !value.ready ? (
              <NotReady {...value} />
            ) : (
              <Load of={pools} what="the pools">
                {({ pools: all }) => {
                  const active = all.filter((pool) => pool.active);
                  if (!active.length) {
                    return (
                      <div className="max-w-prose space-y-3">
                        <p>A worker belongs to a pool, which decides whose jobs it runs. There is none yet.</p>
                        <Link href={platformHref("pools")} className={buttonLook("primary")}>
                          Create a pool
                        </Link>
                      </div>
                    );
                  }
                  return (
                    <>
                      <p className="max-w-prose text-quiet">
                        You get one command to run on the machine. It installs Sentinel {value.version} for {value.archs?.join(" or ")} and connects to{" "}
                        <code className="font-mono text-small text-ink">{value.address}</code>
                        {value.private
                          ? ", which is on a private network: the machine has to be on that network first."
                          : ". That port has to be open in the controller's firewall. The machine itself needs no open port."}
                      </p>
                      <AddWorker pools={active} />
                      {value.private ? null : <PrivateNetwork {...value} />}
                    </>
                  );
                }}
              </Load>
            )
          }
        </Load>
      </div>
      <Load of={enrollments} what="the commands that are not used yet">
        {({ enrollments: all }) => {
          const unused = all.filter(({ state }) => state === "waiting" || state === "installing");
          return unused.length ? (
            <div className="mt-10 max-w-3xl">
              <Part title="Commands not used yet" lead="Each can still add one machine. Withdraw the ones nobody needs.">
                <Unused enrollments={unused} pools={pools.ok ? pools.value.pools : []} />
              </Part>
            </div>
          ) : null;
        }}
      </Load>
    </Page>
  );
}

const NETWORKS: Record<string, string> = { tailscale: "Tailscale", wireguard: "WireGuard", private: "private network" };

/** The controller can keep its port off the internet; which address it uses is set where it runs. */
function PrivateNetwork({ addresses = [], listen }: WorkerSetup) {
  const own = addresses.filter(({ network }) => network !== "public");
  const port = listen?.match(/:(\d+)$/)?.[1];
  if (!own.length || !port) return null;
  return (
    <details className="max-w-prose">
      <summary className="min-h-8 py-1 font-semibold">Keep the port off the internet</summary>
      <div className="mt-1 space-y-3">
        <p>The controller is also on a private network. To let workers connect only there, put one of these lines in its server.toml, then restart sentinel-server. Every worker has to be on that network.</p>
        <ul className="space-y-1">
          {own.map(({ address, interface: name, network }) => (
            <li key={address}>
              <code className="font-mono text-small break-all">{`listen = "${address.includes(":") ? `[${address}]` : address}:${port}"`}</code>{" "}
              <span className="text-quiet">
                {NETWORKS[network]}, {name}
              </span>
            </li>
          ))}
        </ul>
      </div>
    </details>
  );
}

function NotReady(setup: WorkerSetup) {
  const { problems } = setup;
  return (
    <div className="max-w-prose space-y-3">
      <h2 className="text-lead">The controller is not ready for workers</h2>
      <p>Somebody with access to its machine has to change its configuration and restart it. Until then no machine can be added.</p>
      {problems.length ? (
        <ul className="list-disc space-y-1 pl-5">
          {problems.map(({ code, message }) => (
            <li key={code}>{sentence(message)}</li>
          ))}
        </ul>
      ) : null}
      <PrivateNetwork {...setup} />
    </div>
  );
}
