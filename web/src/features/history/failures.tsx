import { Problem } from "@/components/page/load";
import { PageHead } from "@/components/page/page-head";
import { StateGlyph } from "@/components/state";
import { type Column, DataTable } from "@/components/table/data-table";
import { Ago } from "@/components/time/elapsed";
import { Empty } from "@/components/ui/empty";
import { Link } from "@/components/ui/link";
import { branchOf, titleOf } from "@/features/runs/names";
import { count, percent, shortSha, words } from "@/lib/format";
import { failuresHref, flakyHref } from "@/lib/places";
import { logHref, runHref } from "@/lib/routes";
import { runsOf, type Where } from "@/server/history";
import type { RunSummary } from "@/api/types";
import { Strip } from "./charts";
import { Filters, WindowSelect } from "./frame";
import { judgedOf, type Trouble, troublesOf } from "./measure";
import { failuresSentence, standingWords } from "./words";

export const WINDOWS = ["50", "100", "200", "500"];
const MOST = 40;

/** What fails most often, and since which commit? */
export async function Failures({ where, runs }: { where: Where; runs: string }) {
  const answer = await runsOf(where, runs, true);
  if (!answer.ok) {
    return (
      <>
        <PageHead title="The failures could not be read" />
        <Problem fault={answer.error} what={`the runs of ${where.repo}`} />
      </>
    );
  }
  const all = answer.value;
  const judged = judgedOf(all);
  const troubles = troublesOf(all, branchOf);
  const failed = troubles.reduce((sum, { runs: own }) => sum + own.length, 0);
  const open = troubles.filter(({ standing }) => standing.is === "failing");
  const several = judged.filter(({ failure }) => (failure?.failed_jobs ?? 0) > 1).length;
  const rowOf = (group: Trouble[]) => group.slice(0, MOST);
  const columns: Column<Trouble>[] = [
    { head: "What failed", cell: (of) => <What of={of} /> },
    { head: "Runs", width: "w-28", align: "end", phone: "side", cell: ({ runs: own }) => <span>{own.length} <span className="text-faint">({percent(own.length / judged.length)})</span></span> },
    { head: "When, oldest run first", width: "w-52", priority: 2, phone: "off", cell: ({ runs: own }) => <Strip all={judged} own={own} /> },
    { head: "Where, and since when", width: "w-[32%] 3xl:w-[45%]", flows: true, cell: (of) => <Since of={of} /> },
  ];
  return (
    <>
      <PageHead
        title={failuresSentence(all, troubles)}
        facts={
          failed ? (
            <>
              {open.length ? `${open.length === 1 ? "One of these failures is" : `${open.length} of these failures are`} still there.` : "None of these failures is still there."} Counted by the first job that failed in each run
              {several ? `; in ${count(several, "run")} others failed beside it` : ""}.
            </>
          ) : judged.length ? "Runs that were canceled do not count." : null
        }
      />
      <Filters action={failuresHref()} repo={where.repo}>
        <WindowSelect name="runs" label="How many runs" value={runs} options={WINDOWS} of="run" />
      </Filters>
      {troubles.length ? (
        <DataTable
          label="Failures, most often first"
          columns={columns}
          rowKey={({ key }) => key}
          mark={({ runs: own }) => <StateGlyph state={own.at(-1)!.state} label />}
          groups={[
            { key: "open", head: open.length && open.length < troubles.length ? "Still failing" : undefined, count: open.length, rows: rowOf(open) },
            { key: "rest", head: open.length && open.length < troubles.length ? "Gone, or not always there" : undefined, count: troubles.length - open.length, rows: rowOf(troubles.filter((of) => !open.includes(of))) },
          ].filter(({ rows }) => rows.length)}
        />
      ) : (
        <Empty title={judged.length ? "Nothing to look into." : "Its runs will be here once they have ended."} className="border-t" />
      )}
      {troubles.length ? (
        <p className="px-(--gutter) py-3 text-xs text-muted-foreground">
          One that comes and goes on the same code is a flaky test: <Link href={flakyHref({ repo: where.repo })} className="underline decoration-line-strong hover:decoration-current">see which tests are</Link>.
        </p>
      ) : null}
    </>
  );
}

/** The newest of its runs has the lines that explain it. */
function What({ of: { runs, job } }: { of: Trouble }) {
  const last = runs.at(-1)!;
  const { failure } = last;
  const said = failure?.message?.split("\n")[0] ?? (failure?.step ? `Step ${failure.step.id} ${failure.step.exit_code === null ? words(failure.step.outcome) : `ended with exit code ${failure.step.exit_code}`}` : last.state === "infra_failed" ? "The worker or the setup failed, not a step" : "No reason was found in its output");
  const href = failure ? logHref(last.id, failure.attempt, failure.log_seq === null ? undefined : { seq: failure.log_seq }) : runHref(last.id);
  return (
    <span className="block min-w-0">
      <Link href={href} title={failure?.message ?? said} className="block truncate hover:underline">
        {said}
      </Link>
      <span className="block truncate text-xs font-normal text-muted-foreground">
        {job}
        {failure?.test ? `, ${failure.test}` : failure?.path ? `, ${failure.path}${failure.line === null ? "" : `:${failure.line}`}` : ""}
      </span>
    </span>
  );
}

const RunLink = ({ run }: { run: RunSummary }) => (
  <Link href={runHref(run.id)} title={titleOf(run)} className="font-mono text-xs text-foreground underline decoration-line-strong hover:decoration-current">
    {shortSha(run.sha)}
  </Link>
);

function Since({ of: { standing, runs } }: { of: Trouble }) {
  const { text, open } = standingWords(standing);
  const at = standing.is === "failing" ? standing.since : standing.is === "over" ? standing.by : null;
  return (
    <span>
      <span className={open ? "text-warn" : "text-foreground"}>{text}</span>
      {at ? (
        <>
          {" "}
          <RunLink run={at} />
          {at.author ? ` by ${at.author}` : ""}, <Ago ms={at.created_ms} />
          {standing.is === "failing" && standing.before ? <span className="block text-xs text-muted-foreground max-md:inline max-md:before:content-['._']">Passed before in <RunLink run={standing.before} /></span> : null}
        </>
      ) : (
        <span className="text-muted-foreground max-md:before:content-[',_'] md:block md:text-xs">last <Ago ms={runs.at(-1)!.created_ms} /></span>
      )}
    </span>
  );
}
