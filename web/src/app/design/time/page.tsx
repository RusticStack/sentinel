import type { ReactNode } from "react";
import type { JobShape } from "@/api/types";
import { StateGlyph, StateWord } from "@/components/state";
import { axisFor } from "@/components/time/axis";
import { CoreTicks } from "@/components/time/core-ticks";
import { Elapsed } from "@/components/time/elapsed";
import { lanesOf } from "@/components/time/lanes";
import { AxisGrid, Ruler } from "@/components/time/ruler";
import { RunShape } from "@/components/time/run-shape";
import { NowLine, RunningBar } from "@/components/time/running-bar";
import { clock, duration } from "@/lib/format";

export const dynamic = "force-dynamic";

const Part = ({ name, children }: { name: string; children: ReactNode }) => (
  <section className="flex flex-col gap-3 border-t pt-3">
    <h2 className="text-xs text-faint">{name}</h2>
    {children}
  </section>
);

const STATES = ["blocked", "queued", "leased", "running", "passed", "allowed_failure", "failed", "signaled", "out_of_memory", "timed_out", "infra_failed", "canceled", "skipped", "warning"];
const S = 1000;
const usual: JobShape[] = [
  ["lint", "passed", 0, 400, 5 * S, 38 * S],
  ["test", "failed", 38 * S, 38.8 * S, 52 * S, 121 * S],
  ["build", "passed", 38 * S, 66 * S, 80 * S, 204 * S],
  ["deploy", "skipped", null, null, null, null],
];
const live: JobShape[] = [
  ["lint", "passed", 0, 400, 5 * S, 40 * S],
  ["test", "running", 40 * S, 41 * S, 52 * S, null],
  ["build", "preparing", 40 * S, 71 * S, null, null],
  ["deploy", "blocked", null, null, null, null],
];
const matrix = Array.from({ length: 40 }, (_, i): JobShape => {
  const start = (41 + Math.floor(i / 6) * 22 + (i % 6)) * S;
  return [`test (${i})`, [4, 11, 27].includes(i) ? "failed" : "passed", 40 * S, start, start + 5 * S, start + (60 + ((i * 7) % 31)) * S];
});
const rows: { name: string; jobs: JobShape[]; usual: number | null; live?: boolean }[] = [
  { name: "Failed", jobs: usual, usual: 170 * S },
  { name: "Running", jobs: live, usual: 160 * S, live: true },
  { name: "40 jobs", jobs: matrix, usual: 215 * S },
  { name: "Canceled", jobs: [["lint", "passed", 0, 400, 4 * S, 38 * S], ["test", "canceled", 38 * S, 39 * S, 47 * S, 62 * S]], usual: 170 * S },
  { name: "Past the axis", jobs: [["check", "passed", 0, 100, 150, 400], ["restore", "passed", 400, 1200, 9 * S, 2412 * S]], usual: 2380 * S },
  { name: "0.3 s", jobs: [["check", "passed", 0, 100, 200, 340]], usual: null },
  { name: "Queued", jobs: [["image", "queued", 0, null, null, null]], usual: 300 * S, live: true },
];

export default function Page() {
  const axis = axisFor(rows.map(({ jobs, usual: often }) => Math.max(often ?? 0, ...jobs.map((job) => job[5] ?? 0))), { cover: 0.8, ticks: 5 });
  const since = Date.now() - 95 * S;
  return (
    <>
      <h1 className="text-xl">Time and state</h1>
      <Part name="State">
        <ul className="grid grid-cols-2 gap-3 md:grid-cols-4">
          {STATES.map((state) => (
            <li key={state} className="flex items-center gap-2">
              <StateGlyph state={state} progress={0.6} />
              <StateWord state={state}>{state === "warning" ? "Slower" : undefined}</StateWord>
            </li>
          ))}
        </ul>
      </Part>
      <Part name="Runs on one axis">
        <div className="border">
          <div className="@container grid h-7 grid-cols-[8rem_minmax(0,1fr)_7rem_5rem] items-center gap-3 border-b bg-well px-3 text-2xs text-faint">
            <span>Run</span>
            <Ruler {...axis} />
            <span>Small</span>
            <span className="text-right">Time</span>
          </div>
          {rows.map(({ name, jobs, usual: often, live: running }) => (
            <div key={name} className="grid h-13 grid-cols-[8rem_minmax(0,1fr)_7rem_5rem] items-center gap-3 border-b px-3 last:border-b-0">
              <span>{name}</span>
              <span className="relative flex h-full items-center">
                <AxisGrid {...axis} />
                <RunShape lanes={lanesOf(jobs)} axis={axis.axis} usual={often} since={running ? since : null} />
              </span>
              <RunShape lanes={lanesOf(jobs)} axis={axis.axis} usual={null} since={running ? since : null} size="sm" />
              <span className="text-right">{running ? <Elapsed since={since} className="text-live" /> : clock(Math.max(...jobs.map((job) => job[5] ?? 0)))}</span>
            </div>
          ))}
        </div>
      </Part>
      <Part name="Bar and now">
        <div className="relative h-6 overflow-hidden rounded-sm bg-trace-dim/55">
          <RunningBar since={since} span={160 * S} />
          <NowLine since={since} span={160 * S} />
        </div>
        <p>
          Running for <Elapsed since={since} words />, usually {duration(160 * S)}
        </p>
      </Part>
      <Part name="Cores">
        {([[24, 14, "online"], [4, 0, "online"], [64, 40, "online"], [128, 90, "online"], [8, 2, "draining"], [12, 0, "offline"], [8, 11, "online"]] as const).map(([cores, busy, state]) => (
          <div key={`${cores} ${busy}`} className="grid grid-cols-[16rem_1fr] items-center gap-3">
            <CoreTicks cores={cores} busy={busy} state={state} />
            <span className="text-muted-foreground">
              {busy} of {cores}, {state}
            </span>
          </div>
        ))}
      </Part>
    </>
  );
}
