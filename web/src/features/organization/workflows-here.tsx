import type { Workflows } from "@/api/sources";
import { count } from "@/lib/format";
import { Link } from "@/components/ui/link";
import { organizationHref } from "@/lib/places";
import { read } from "@/server/controller";
import { repositoryPath } from "@/server/organizations";

/** What GitHub Actions runs in a repository that has no pipeline yet, and the two ways to have it done here. Nothing where there is none. */
export async function WorkflowsHere({ slug, name }: { slug: string; name: string }) {
  const found = await read<Workflows>(`${repositoryPath(slug, name)}/workflows`);
  // The pipeline above does not depend on it.
  if (!found.ok || !found.value.workflows.length) return null;
  const { workflows } = found.value;
  return (
    <section aria-labelledby="workflows-here" className="border-t px-(--gutter) py-4">
      <h3 id="workflows-here" className="font-medium">
        GitHub Actions has {count(workflows.length, "workflow", "workflows")} here
      </h3>
      <ul className="mt-2 flex flex-col gap-1.5">
        {workflows.map((each) => (
          <li key={each.path} className="flex flex-wrap gap-x-3">
            <code className="font-mono text-xs leading-5 wrap-anywhere">{each.path.replace(".github/workflows/", "")}</code>
            <span className="min-w-0 text-muted-foreground wrap-anywhere">{"jobs" in each ? each.jobs.map((job) => job.name ?? job.job).join(", ") : "could not be read"}</span>
          </li>
        ))}
      </ul>
      <p className="mt-3 max-w-[72ch] text-muted-foreground">
        They go on running on GitHub. To replace them, put their commands into the pipeline above and delete them once it is green. To keep them,{" "}
        <Link href={organizationHref(slug, "runner", { repo: name })} className="text-foreground underline decoration-line-strong hover:decoration-current">
          let their jobs run on your workers
        </Link>
        .
      </p>
    </section>
  );
}
