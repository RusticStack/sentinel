import type { Metadata } from "next";
import type { ComparedAttempt, Comparison } from "@/api/work";
import { changeOf, nanos, PHASES, timeOf } from "@/features/history/phases";
import { attemptOf, repositoryOf } from "@/features/history/query";
import { shortId } from "@/lib/format";
import { compareHref, durationsHref } from "@/lib/places";
import { logHref, runHref } from "@/lib/routes";
import { read } from "@/server/controller";
import { repositoryPath } from "@/server/organizations";
import { buttonLook } from "@/ui/button";
import { Link } from "@/ui/link";
import { Load } from "@/ui/load";
import { Page } from "@/ui/page";
import { Cell, Name, Row, Table } from "@/ui/table";
import { Ago } from "@/ui/time";

export const metadata: Metadata = { title: "Compare attempts" };

export default async function ComparePage({ searchParams }: PageProps<"/history/compare">) {
  const raw = await searchParams;
  const where = repositoryOf(raw);
  const [base, head] = [attemptOf(raw, "base"), attemptOf(raw, "head")];
  const trail = [{ label: "Job durations", href: durationsHref({ repo: where?.repo }) }];
  if (!where || !base || !head || base === head) {
    return (
      <Page title="Compare attempts" trail={trail}>
        <p className="mt-4 max-w-prose">{base && base === head ? "You chose the same attempt twice. Choose two different ones." : "Open a job in the durations of a repository, and choose two of its attempts there."}</p>
        <Link href={durationsHref({ repo: where?.repo })} className={buttonLook("plain", "mt-4")}>
          Go to job durations
        </Link>
      </Page>
    );
  }
  const comparison = await read<Comparison>(`${repositoryPath(where.tenant, where.name)}/compare?${new URLSearchParams({ base, head })}`);
  if (!comparison.ok && comparison.error.status === 404) {
    return (
      <Page title="Compare attempts" trail={trail}>
        <p className="mt-4 max-w-prose">One of these attempts is not in {where.repo}, or no longer exists.</p>
      </Page>
    );
  }
  return (
    <Page
      title={comparison.ok ? `Two attempts of ${comparison.value.job}` : "Compare attempts"}
      trail={trail}
      action={
        <Link href={compareHref({ repo: where.repo, base: head, head: base })} className={buttonLook()}>
          Swap before and after
        </Link>
      }
    >
      <div className="mt-4">
        <Load of={comparison} what="the comparison">
          {(value) => <Compared {...value} />}
        </Load>
      </div>
    </Page>
  );
}

function Compared({ job, base, head, delta_ns }: Comparison) {
  const rows = [{ key: "total" as const, label: "Duration", part: undefined }, ...PHASES];
  return (
    <div className="max-w-4xl space-y-6">
      <div className="grid gap-6 sm:grid-cols-2">
        <Side title="Before" side={base} />
        <Side title="After" side={head} />
      </div>
      <Table caption={`Phases of ${job}, before and after`} tight columns={["Phase", { label: "Before", number: true }, { label: "After", number: true }, { label: "Change", number: true }]}>
        {rows.map(({ key, label, part }) => (
          <Row key={key}>
            <Name>
              <span className={part ? "pl-4 font-normal text-quiet" : ""}>{label}</span>
            </Name>
            <Cell label="Before" number>
              {nanos(timeOf(base, key))}
            </Cell>
            <Cell label="After" number>
              {nanos(timeOf(head, key))}
            </Cell>
            <Cell label="Change" number>
              <span className="whitespace-normal">{changeOf(delta_ns[key], timeOf(base, key))}</span>
            </Cell>
          </Row>
        ))}
      </Table>
      <p className="max-w-prose text-quiet">A change is given only where both attempts measured the phase. Checkout and image pull run side by side, so the duration counts only the longer one.</p>
    </div>
  );
}

function Side({ title, side }: { title: string; side: ComparedAttempt }) {
  return (
    <section>
      <h2 className="text-small text-quiet">{title}</h2>
      <p className="text-title">{nanos(side.total_ns)}</p>
      <p>
        <Link href={runHref(side.run)} className="underline">
          Run {shortId(side.run).slice(4)}
        </Link>
        , <Ago ms={side.created_ms} />,{" "}
        <Link href={logHref(side.run, side.attempt)} className="underline">
          {side.fence > 1 ? `log of attempt ${side.fence}` : "log"}
          <span className="sr-only"> ({title.toLowerCase()})</span>
        </Link>
      </p>
      {side.present ? null : <p className="text-warn">It has not finished, so nothing is measured yet.</p>}
    </section>
  );
}
