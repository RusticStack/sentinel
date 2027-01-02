"use client";
import { type ReactNode, useState } from "react";
import type { Updates } from "@/api/administration";
import { BusyButton } from "@/components/form/busy-button";
import { useChange } from "@/components/form/use-change";
import { sentence } from "@/components/page/load";
import { StateGlyph } from "@/components/state";
import { Ago } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";
import { Command } from "@/features/workers/command";
import { day } from "@/lib/format";
import { later } from "@/lib/later";

const Final = later(() => import("@/components/form/final"));
const PATH = "/api/v1/admin/updates";

const DOING: Record<NonNullable<Updates["running"]>["phase"], string> = {
  waiting: "Waits for the machine to begin",
  checking: "Checks who made the release",
  downloading: "Downloads the release",
  installing: "Installs the release. This page does not answer while the controller starts again",
};

/** What runs, what there is, and what the last update came to. */
export function UpdateNow({ of }: { of: Updates }) {
  const [asking, setAsking] = useState(false);
  const { busy, press, send } = useChange();
  const { installed, newest, running, last } = of;
  const newer = newest?.is_newer ? newest : null;
  return (
    <>
      <div className="flex flex-wrap items-center gap-x-6 gap-y-2.5 border-t px-(--gutter) py-3">
        <div className="min-w-0 flex-1 basis-72">
          <p>Sentinel {installed} is installed.</p>
          <p className="text-xs break-words text-muted-foreground">
            <Looked of={of} />
          </p>
        </div>
        {of.mode === "off" ? null : (
          <BusyButton size="sm" busy={of.checking || busy === "check"} onClick={() => press("check", `${PATH}/check`, { body: {} }, "GitHub is asked for the newest release.", "Nothing was asked.")}>
            {of.checking ? "Looking…" : "Look now"}
          </BusyButton>
        )}
      </div>
      {running ? (
        <Line state="running">
          <p role="status">Sentinel {running.version} is being installed.</p>
          <p className="text-xs text-muted-foreground">
            {DOING[running.phase]}. {running.by ? `Asked for by ${running.by}` : "Begun"} <Ago ms={running.since_ms} />.
          </p>
        </Line>
      ) : null}
      {newer ? (
        <div className="flex flex-wrap items-start gap-x-6 gap-y-2.5 border-t px-(--gutter) py-3">
          <div className="min-w-0 flex-1 basis-72">
            <p className="font-medium break-words">
              Sentinel {newer.version} of {day(newer.date)} is there
              {newer.published_ms ? (
                <>
                  , published <Ago ms={newer.published_ms} />
                </>
              ) : null}
            </p>
            {newer.avoided ? <p className="text-xs text-warn">It did not stay installed here before, so it is installed only when you ask for it.</p> : null}
            {newer.notes ? <pre className="mt-2 max-h-96 max-w-[80ch] overflow-y-auto font-sans text-sm [overflow-wrap:anywhere] whitespace-pre-wrap text-muted-foreground" tabIndex={0} role="region" aria-label={`Notes of ${newer.version}`}>{newer.notes.replace(/^#{1,6} +/gm, "")}</pre> : null}
            {newer.page ? (
              <a href={newer.page} target="_blank" rel="noreferrer" className="mt-2 inline-block text-xs underline">
                The release on GitHub
              </a>
            ) : null}
            {of.able ? null : (
              <div className="mt-2 text-muted-foreground">
                {of.command ? (
                  <>
                    This installation cannot update itself yet. Run this once on the controller&apos;s machine:
                    <Command text={of.command} />
                  </>
                ) : (
                  "The installer did not make this installation, so it is updated where it was set up. In containers, build the images from the new release's package, with its version as their tag, and start them in place of these. The data stays in its volume."
                )}
              </div>
            )}
          </div>
          {of.able && !running ? (
            <Button size="sm" variant="primary" aria-haspopup="dialog" onClick={() => setAsking(true)}>
              Update now
            </Button>
          ) : null}
        </div>
      ) : null}
      {last ? (
        <Line state={last.phase === "done" && !last.message ? "passed" : last.phase === "failed" ? "failed" : "warning"}>
          <p>
            {last.phase === "done" ? `Sentinel ${last.version} was installed` : last.phase === "failed" ? `Sentinel ${last.version} did not come up, and the version before runs again` : `Sentinel ${last.version} was not installed`} <Ago ms={last.ended_ms} />.
          </p>
          {last.message ? <p className="max-w-[80ch] text-xs [overflow-wrap:anywhere] whitespace-pre-wrap text-muted-foreground">{sentence(last.message)}</p> : null}
        </Line>
      ) : null}
      {asking && newer ? (
        <Final
          title={`Update to Sentinel ${newer.version}?`}
          action="Update"
          keep="Not now"
          name={newer.version}
          last="What does not come up is taken back by itself."
          onConfirm={async (proof) => {
            const result = await send("now", `${PATH}/now`, { method: "POST", body: { proof } }, `Sentinel ${newer.version} is asked for.`);
            return result.ok ? null : result.error;
          }}
          onClose={() => setAsking(false)}
        >
          <span>The controller stops for a moment and starts as {newer.version}. Pages do not answer until then, and jobs go on.</span>
          <span>{of.workers_follow ? "Afterwards the workers follow, one after another, each once its jobs are done." : "The workers stay as they are until they are upgraded too."}</span>
        </Final>
      ) : null}
    </>
  );
}

function Looked({ of }: { of: Updates }) {
  const { checked_ms, check_error, newest } = of;
  if (of.mode === "off") return <>GitHub is not asked for releases.</>;
  if (!checked_ms) return <>GitHub was not asked for releases yet.</>;
  if (check_error)
    return (
      <span className="text-warn">
        The last look for a release failed <Ago ms={checked_ms} />: {check_error}
      </span>
    );
  return (
    <>
      {newest?.is_newer ? "There is a newer release." : newest ? `There is no newer release than ${newest.version} of ${day(newest.date)}.` : "There is no release yet."} Looked <Ago ms={checked_ms} />.
    </>
  );
}

const Line = ({ state, children }: { state: string; children: ReactNode }) => (
  <div className="flex items-start gap-2.5 border-t px-(--gutter) py-3">
    <StateGlyph state={state} className="mt-0.75" />
    <div className="min-w-0">{children}</div>
  </div>
);
