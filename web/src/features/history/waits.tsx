import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { type Column, DataTable } from "@/components/table/data-table";
import { axisFor } from "@/components/time/axis";
import { Ago } from "@/components/time/elapsed";
import { Empty } from "@/components/ui/empty";
import { Link } from "@/components/ui/link";
import { count, duration } from "@/lib/format";
import { queueHref, waitsHref } from "@/lib/places";
import { runHref } from "@/lib/routes";
import { runsOf, type Where } from "@/server/history";
import { LengthBar, RunBars } from "./charts";
import { Filters, WindowSelect } from "./frame";
import { waitsOf } from "./measure";
import { waitsSentence } from "./words";

export const WINDOWS = ["50", "100", "200", "500"];
const MOST_JOBS = 40;
/** What nobody goes for a coffee over. */
const LONG_MS = 60_000;
type Row = ReturnType<typeof waitsOf>["jobs"][number];

/** How long do jobs wait for a worker? */
export async function Waits({ where, runs }: { where: Where; runs: string }) {
  const answer = await runsOf(where, runs);
  if (!answer.ok) {
    return (
      <>
        <PageHead title="How long jobs waited could not be read" />
        <Problem fault={answer.error} what={`the runs of ${where.repo}`} />
      </>
    );
  }
  const waits = waitsOf(answer.value);
  const { axis } = axisFor(waits.jobs.map(({ within }) => within));
  const title = waitsSentence(where.repo, waits);
  const columns: Column<Row>[] = [
    { head: "Job", width: "w-[28%]", cell: ({ name }) => <span className="block truncate" title={name}>{name}</span> },
    { head: "Median", width: "w-24", align: "end", phone: "side", cell: ({ median }) => duration(median) },
    { head: "On one scale", phone: "off", cell: ({ median, within }) => <LengthBar ready={null} whole={median} within={within} axis={axis} /> },
    { head: "19 of 20 within", width: "w-32", align: "end", cell: ({ within }) => <span className={within > LONG_MS ? "text-warn" : "text-muted-foreground"}><span className="md:hidden">19 of 20 within </span>{duration(within)}</span> },
    { head: "Longest", width: "w-52", align: "end", priority: 2, cell: ({ longest: { ms, run } }) => <span className="text-muted-foreground"><span className="md:hidden">longest </span><Link href={runHref(run.id)} className="hover:text-foreground hover:underline">{duration(ms)}</Link>, <Ago ms={run.created_ms} /></span> },
    { head: "Started", width: "w-20", align: "end", priority: 3, phone: "off", cell: ({ count: started }) => <span className="text-muted-foreground">{started}</span> },
  ];
  return (
    <>
      <PageHead
        title={title}
        facts={
          waits.count ? (
            <>
              {waits.long ? `${count(waits.long, "job")} of ${waits.count.toLocaleString("en")} waited longer than a minute.` : "No job waited longer than a minute."} Counted from when a job could start, after the jobs it needs. Why jobs wait now is in the{" "}
              <Link href={queueHref()} className="underline decoration-line-strong hover:decoration-current">queue</Link>.
            </>
          ) : null
        }
      />
      <Filters action={waitsHref()} repo={where.repo}>
        <WindowSelect name="runs" label="How many runs" value={runs} options={WINDOWS} of="run" />
      </Filters>
      {waits.jobs.length ? (
        <>
          <RunBars points={waits.runs} warnOver={LONG_MS} label={`The longest wait of a job in each of ${count(waits.runs.length, "run")}. ${title}.`} />
          <DataTable label="Jobs, longest waits first" columns={columns} rowKey={({ name }) => name} groups={[{ key: "all", rows: waits.jobs.slice(0, MOST_JOBS) }]} />
          {waits.jobs.length > MOST_JOBS ? <p className="px-(--gutter) py-3 text-xs text-muted-foreground">And {count(waits.jobs.length - MOST_JOBS, "more job")} that waited less</p> : null}
        </>
      ) : (
        <Empty title="No job of these runs has had a worker yet." className="border-t" />
      )}
    </>
  );
}
