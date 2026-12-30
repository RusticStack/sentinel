import type { OnlyOnGithub } from "@/api/sources";
import { Problem } from "@/components/page/load";
import { GithubChecks } from "@/components/run/github-checks";
import { Section } from "@/components/run/section";
import { Refresh } from "@/components/shell/changes";
import { Ago } from "@/components/time/elapsed";
import { ChevronRightIcon, ExternalLinkIcon } from "@/components/ui/icons";
import { place } from "@/features/organization/source-words";
import { sourceOf as addressOf } from "@/features/runs/web-page";
import { read, required } from "@/server/controller";
import { repositoryPath } from "@/server/organizations";
import { sourceOf } from "@/server/repositories";

/** So many commits show their jobs at once. The others open. */
const OPEN = 8;

/** The jobs that GitHub ran for a repository that never ran here. They say nothing about how the repository stands. */
export async function CommitsOnGithub({ slug, name }: { slug: string; name: string }) {
  const at = Date.now();
  const [source, answer] = await Promise.all([sourceOf(slug, name), read<OnlyOnGithub>(`${repositoryPath(slug, name)}/on-github`)]);
  const found = await required(answer);
  if (!found.ok) return <Problem fault={found.error} what="its jobs on GitHub" />;
  const url = source.ok && source.value.bound && source.value.kind === "github" ? `https://${place(source.value)}` : null;
  return (
    <>
      <Refresh on={["repositories"]} at={at} />
      {found.value.commits.length ? (
        <Section id="on-github" title="On GitHub" lead="Jobs of the newest commits and open pull requests that Sentinel did not run" className="border-t">
          {found.value.commits.map(({ sha, pr, ref, subject, author, at_ms, on_github }, i) => {
            const { commit, pull } = addressOf({ web_page: url ? { forge: "github", url } : null, sha, ref, pr });
            const where = pull ?? commit;
            return (
              <details key={`${pr} ${sha}`} open={i < OPEN} className="group border-t">
                <summary className="flex min-h-10 cursor-pointer list-none items-center gap-2.5 px-(--gutter) -outline-offset-2! transition-colors hover:bg-muted pointer-coarse:min-h-11 [&::-webkit-details-marker]:hidden">
                  <ChevronRightIcon className="size-3 shrink-0 text-faint transition-transform group-open:rotate-90" />
                  <span className="min-w-0 flex-1 truncate font-medium" title={subject ?? undefined}>
                    {subject ?? "No title"}
                  </span>
                  <span className="max-w-[40%] shrink-0 truncate text-xs text-muted-foreground max-md:hidden">
                    {pr === null ? ref.replace(/^refs\/heads\//, "") : `PR #${pr}`} · <span className="font-mono">{sha.slice(0, 7)}</span>
                    {author ? ` · ${author}` : ""}
                  </span>
                  <Ago ms={at_ms} className="shrink-0 text-xs text-muted-foreground" />
                </summary>
                <GithubChecks checks={on_github} now={at} />
                {where ? (
                  <a href={where} target="_blank" rel="noreferrer" className="flex min-h-8 items-center gap-1.5 border-t px-(--gutter) text-xs text-muted-foreground hover:text-foreground hover:underline pointer-coarse:min-h-11">
                    {pr === null ? "Commit" : `Pull request #${pr}`} on GitHub
                    <ExternalLinkIcon className="size-3" />
                  </a>
                ) : null}
              </details>
            );
          })}
        </Section>
      ) : null}
    </>
  );
}
