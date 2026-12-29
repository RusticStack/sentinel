"use client";
import { usePathname } from "next/navigation";
import { type ReactNode, type Ref, useRef } from "react";
import { StateGlyph } from "@/components/state";
import { FolderGit2Icon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { Skeleton } from "@/components/ui/skeleton";
import { isAt } from "@/lib/nav";
import { ALL_REPOSITORIES, repositoryHref } from "@/lib/routes";
import { useStill } from "@/components/table/use-still";
import { useStanding } from "./live";

export const ROW =
  "relative flex h-7.5 w-full min-w-0 items-center gap-2.5 rounded-md px-2 text-left text-muted-foreground transition-colors hover:bg-accent hover:text-foreground focus-visible:outline-offset-[-2px] aria-[current]:bg-accent aria-[current]:text-foreground pointer-coarse:h-10 rail:w-8";
/** Its words, which an icon alone goes without on the screen but not for a screen reader. */
export const WORDS = "min-w-0 flex-1 truncate rail:sr-only";

/** `covers`: also current on what lies under another address. */
export function PlaceLink({ href, tip, covers, children }: { href: string; tip: string; covers?: string; children: ReactNode }) {
  const path = usePathname();
  return (
    <Link href={href as "/"} data-tip={tip} aria-current={isAt(covers ?? href, path) ? "page" : undefined} className={ROW}>
      {children}
    </Link>
  );
}

const SAYS = { stuck: "that will not start by themselves", offline: "offline" };

/** How much somebody has to do something about. Nothing at zero. */
export function Count({ of }: { of: keyof typeof SAYS }) {
  const count = useStanding()[of];
  if (!count) return null;
  return (
    <span className="shrink-0 text-xs font-medium text-warn rail:absolute rail:top-1 rail:right-1 rail:size-1.5 rail:rounded-full rail:bg-current">
      <span className="rail:sr-only">
        {count}
        <span className="sr-only"> {SAYS[of]}</span>
      </span>
    </span>
  );
}

/** Those with the newest runs. The mark is that of the default branch, or of one that fails while that is not known. */
export function Repositories() {
  const group = useRef<HTMLDivElement>(null);
  const { repositories } = useStill(group, useStanding());
  const path = usePathname();
  return (
    <Group title="Repositories" ref={group}>
      {repositories.map(({ id, name, full, branch, state }) => (
        <li key={id}>
          <Link href={repositoryHref(id)} data-tip={full} title={full} aria-current={isAt(repositoryHref(id), path) ? "page" : undefined} className={ROW}>
            <span className="flex w-4 shrink-0 justify-center">
              {state ? <StateGlyph state={state} label={`${branch}: ${WORD[state] ?? state}`} /> : <span className="size-1 rounded-full bg-trace-dim" />}
            </span>
            <span className={WORDS}>{name}</span>
          </Link>
        </li>
      ))}
      <li className={repositories.length ? "rail:hidden" : ""}>
        <Link href={ALL_REPOSITORIES} data-tip="All repositories" aria-current={path === ALL_REPOSITORIES ? "page" : undefined} className={ROW}>
          <FolderGit2Icon />
          <span className={WORDS}>All repositories</span>
        </Link>
      </li>
    </Group>
  );
}

const WORD: Record<string, string> = { passed: "passed", allowed_failure: "passed, with allowed failures", failed: "failed", timed_out: "timed out", infra_failed: "infrastructure failed", canceled: "canceled", skipped: "skipped" };

export const Group = ({ title, ref, children }: { title: string; ref?: Ref<HTMLDivElement>; children: ReactNode }) => (
  <div ref={ref}>
    <h2 className="flex h-7 items-center px-2 text-xs text-faint rail:sr-only">{title}</h2>
    <ul aria-label={title} className="flex flex-col rail:border-t rail:pt-2">
      {children}
    </ul>
  </div>
);

export const RepositoriesSoon = () => (
  <Group title="Repositories">
    {[52, 76, 44, 64, 58].map((width) => (
      <li key={width} aria-hidden="true" className="flex h-7.5 items-center gap-2.5 px-2">
        <span className="flex w-4 justify-center">
          <Skeleton className="size-3" />
        </span>
        <span className="rail:hidden" style={{ width }}>
          <Skeleton className="h-3 w-full" />
        </span>
      </li>
    ))}
  </Group>
);
