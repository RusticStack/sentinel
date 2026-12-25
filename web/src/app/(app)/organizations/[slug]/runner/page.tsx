import type { Metadata } from "next";
import type { RunnerMode } from "@/api/administration";
import { RunnerSwitch } from "@/features/organization/runner";
import { read, required } from "@/server/controller";
import { standing, tenantPath } from "@/server/organizations";
import { Load } from "@/ui/load";
import { Part } from "@/ui/page";
import { StateMark } from "@/ui/state";

export const metadata: Metadata = { title: "GitHub runners" };

export default async function RunnerPage({ params }: PageProps<"/organizations/[slug]/runner">) {
  const { slug } = await params;
  const [mode, { admin }] = await Promise.all([read<RunnerMode>(`${tenantPath(slug)}/runner-mode`).then(required), standing(slug)]);
  return (
    <Part
      title="Runners for GitHub Actions"
      lead="GitHub Actions stays in charge of your workflows, and Sentinel gives each job a clean machine that is thrown away afterwards. Only for private repositories: a public one would let strangers run code on your workers."
    >
      <Load of={mode} what="whether it is on">
        {({ enabled, classes, missing }) => (
          <div className="max-w-prose space-y-6">
            <p className="flex items-center gap-2">
              <StateMark state={enabled ? "passed" : "canceled"} />
              <strong className="font-semibold">{enabled ? "On" : "Off"}</strong>
            </p>
            {admin ? <RunnerSwitch slug={slug} enabled={enabled} missing={missing} /> : <p className="text-quiet">An administrator of {slug} can change this.</p>}
            <section aria-labelledby="labels">
              <h3 id="labels" className="font-semibold">
                Labels to use
              </h3>
              {classes.length ? (
                <>
                  <p className="mt-1">Name one of these in a job of your workflow file. Jobs with other labels stay where they are.</p>
                  <ul className="mt-2 flex flex-wrap gap-2">
                    {classes.map((label) => (
                      <li key={label}>
                        <code className="rounded-control bg-surface px-2 py-1 font-mono text-small">{label}</code>
                      </li>
                    ))}
                  </ul>
                  <pre tabIndex={0} role="region" aria-label="Example" className="mt-3 overflow-auto rounded-panel bg-surface p-3 font-mono text-small">
                    {`jobs:\n  test:\n    runs-on: ${classes[0]}`}
                  </pre>
                </>
              ) : (
                <p className="mt-1">This controller offers none yet, so no job would come here. Its operator sets them in the configuration.</p>
              )}
            </section>
          </div>
        )}
      </Load>
    </Part>
  );
}
