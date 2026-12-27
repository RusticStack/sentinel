import type { Metadata } from "next";
import type { ReactNode } from "react";
import type { ComparedAttempt, Comparison } from "@/api/work";
import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { TopBar } from "@/components/shell/top-bar";
import { DataTable } from "@/components/table/data-table";
import { axisFor, place } from "@/components/time/axis";
import { Ago } from "@/components/time/elapsed";
import { buttonVariants } from "@/components/ui/button";
import { Link } from "@/components/ui/link";
import { changeOf, nanos, PHASES, timeOf } from "@/features/history/phases";
import { attemptOf, repositoryOf } from "@/features/history/query";
import { comparisonSentence } from "@/features/history/words";
import { shortId } from "@/lib/format";
import { capital } from "@/lib/in-words";
import { compareHref, durationsHref } from "@/lib/places";
import { logHref, runHref } from "@/lib/routes";
import { read, required } from "@/server/controller";
import { repositoryPath } from "@/server/organizations";

export const metadata: Metadata = { title: "Compare attempts" };

export default async function ComparePage({ searchParams }: PageProps<"/history/compare">) {
  const raw = await searchParams;
  const where = repositoryOf(raw);
  const [base, head] = [attemptOf(raw, "base"), attemptOf(raw, "head")];
  const trail = [{ label: "History", href: durationsHref() }, ...(where ? [{ label: where.repo, href: durationsHref({ repo: where.repo }) }] : [])];
  const frame = (children: ReactNode) => (
    <>
      <TopBar trail={trail} page="Compare" />
      {children}
    </>
  );
  const none = (facts: string) =>
    frame(
      <>
        <PageHead title="Nothing to compare" facts={facts} />
        <div className="px-(--gutter)">
          <Link href={durationsHref({ repo: where?.repo })} className={buttonVariants()}>
            Choose a job
          </Link>
        </div>
      </>,
    );
  if (!where || !base || !head) return none("Open a job in the speed of a repository, and choose two of its attempts there.");
  if (base === head) return none("You chose the same attempt twice. Choose two different ones.");
  const comparison = await required(await read<Comparison>(`${repositoryPath(where.tenant, where.name)}/compare?${new URLSearchParams({ base, head })}`));
  if (!comparison.ok) {
    if (comparison.error.status === 404) return none(`One of these attempts is not in ${where.repo}, or no longer exists.`);
    return frame(
      <>
        <PageHead title="The attempts could not be compared" />
        <Problem fault={comparison.error} what="the comparison" />
      </>,
    );
  }
  return frame(<Compared of={comparison.value} swap={compareHref({ repo: where.repo, base: head, head: base })} />);
}

function Compared({ of, swap }: { of: Comparison; swap: ReturnType<typeof compareHref> }) {
  const { job, base, head, delta_ns } = of;
  // What changed most is what somebody came for.
  const rows = PHASES.toSorted((a, b) => Math.abs(delta_ns[b.key] ?? 0) - Math.abs(delta_ns[a.key] ?? 0)).map((phase) => ({ ...phase, before: timeOf(base, phase.key), after: timeOf(head, phase.key), delta: delta_ns[phase.key] }));
  const { axis } = axisFor(rows.flatMap(({ before, after }) => [(before ?? 0) / 1e6, (after ?? 0) / 1e6]));
  const width = (ns: number | undefined) => ({ width: ns === undefined ? 0 : place(ns / 1e6, axis) });
  return (
    <>
      <PageHead
        title={capital(comparisonSentence(of))}
        facts={
          <>
            Before: <Side of={base} />. After: <Side of={head} />.
          </>
        }
        actions={
          <Link href={swap} className={buttonVariants({ size: "sm" })}>
            Swap before and after
          </Link>
        }
      />
      <DataTable
        label={`Phases of ${job}, what changed most first`}
        rowKey={({ key }) => key}
        groups={[{ key: "all", rows }]}
        columns={[
          { head: "Phase", width: "w-52", cell: ({ label, part }) => <>{label}{part ? <span className="font-normal text-muted-foreground">, part of checkout</span> : null}</> },
          {
            head: "Before, and after under it",
            phone: "off",
            cell: ({ before, after, delta }) => (
              <span aria-hidden="true" className="flex flex-col gap-0.5 py-1">
                <span className="h-2 bg-trace-dim" style={width(before)} />
                <span className={`h-2 ${delta !== undefined && delta > 0 ? "bg-warn" : "bg-trace"}`} style={width(after)} />
              </span>
            ),
          },
          { head: "Before", width: "w-24", align: "end", cell: ({ before }) => <span className="text-muted-foreground"><span className="md:hidden">before </span>{nanos(before)}</span> },
          { head: "After", width: "w-24", align: "end", cell: ({ after }) => <><span className="md:hidden">after </span>{nanos(after)}</> },
          { head: "Change", width: "w-40", align: "end", phone: "side", cell: ({ delta, before }) => changeOf(delta, before) },
        ]}
      />
      <p className="px-(--gutter) py-3 text-xs text-muted-foreground">A change is given only where both attempts measured the phase. Checkout and image pull run side by side, so the whole counts only the longer one.</p>
    </>
  );
}

const Side = ({ of: { run, attempt, fence, created_ms, total_ns, present } }: { of: ComparedAttempt }) => (
  <>
    {present ? nanos(total_ns) : <span className="text-warn">not finished</span>} in{" "}
    <Link href={runHref(run)} className="text-foreground underline decoration-line-strong hover:decoration-current">
      run {shortId(run).slice(4)}
    </Link>
    , <Ago ms={created_ms} />,{" "}
    <Link href={logHref(run, attempt)} className="text-foreground underline decoration-line-strong hover:decoration-current">
      {fence > 1 ? `log of attempt ${fence}` : "log"}
    </Link>
  </>
);
