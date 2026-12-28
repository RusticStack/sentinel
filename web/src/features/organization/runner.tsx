"use client";
import { lazy, Suspense, useState } from "react";
import type { RunnerSwitched } from "@/api/administration";
import type { Fault } from "@/api/loaded";
import { BusyButton } from "@/components/form/busy-button";
import { FormProblem } from "@/components/form/form-problem";
import { useChange, why } from "@/components/form/use-change";
import { Button } from "@/components/ui/button";
import { permissions } from "./runner-words";

const Confirm = lazy(() => import("@/components/form/confirm"));

function refusal(fault: Fault): string {
  const { reason, missing } = fault.details ?? {};
  if (Array.isArray(missing)) return `The GitHub App lacks permissions: ${permissions(missing.map(String))}. Grant them on GitHub, then try again.`;
  if (reason === "not_configured") return "The GitHub App is not installed for this organization. Install it first, then try again.";
  if (reason === "no_private_repository") return "None of its repositories is private on GitHub, so there is nothing this could serve.";
  return why(fault);
}

/** Whether it is on, what that means, and the one press that changes it. */
export function RunnerSwitch({ slug, enabled, admin }: { slug: string; enabled: boolean; admin: boolean }) {
  const { busy, send } = useChange();
  const [error, setError] = useState<string | null>(null);
  const [left, setLeft] = useState<string[]>([]);
  const [stopping, setStopping] = useState(false);
  const path = `/api/v1/tenants/${encodeURIComponent(slug)}/runner-mode`;

  async function start() {
    setError(null);
    const result = await send<RunnerSwitched>("start", path, { body: { enabled: true } }, "Jobs with one of the labels come to your workers from now on.");
    if (result.ok) setLeft(result.value.refused);
    else setError(refusal(result.error));
  }

  return (
    <div className="flex flex-col gap-2 px-(--gutter) py-4">
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div className="min-w-0">
          <p className="flex items-center gap-2.5 text-lg">
            <span aria-hidden className={`size-2.5 rounded-full ${enabled ? "bg-pass" : "border border-input"}`} />
            {enabled ? "On" : "Off"}
          </p>
          <p className="mt-0.5 max-w-[72ch] text-muted-foreground">
            {enabled ? "Jobs that name one of the labels run on your workers." : "Every job runs where its workflow says now."}
            {admin ? "" : ` An administrator of ${slug} can change this.`}
          </p>
        </div>
        {!admin ? null : enabled ? (
          <Button variant="danger-quiet" aria-haspopup="dialog" onClick={() => setStopping(true)}>
            Turn off
          </Button>
        ) : (
          <BusyButton variant="primary" busy={busy === "start"} onClick={start}>
            {busy === "start" ? "Turning on…" : "Turn on"}
          </BusyButton>
        )}
      </div>
      <FormProblem>{error}</FormProblem>
      {left.length ? (
        <p role="status" className="max-w-[72ch] text-warn">
          Not served, because GitHub does not call them private: <span className="text-foreground">{left.map((remote) => remote.replace(/^https:\/\/github\.com\//, "")).join(", ")}</span>.
        </p>
      ) : null}
      <Suspense fallback={null}>
        {stopping ? (
          <Confirm
            title="Turn off runners for GitHub Actions?"
            action="Turn off"
            keep="Keep them on"
            onConfirm={async () => {
              const result = await send("stop", path, { body: { enabled: false } }, "Runners for GitHub Actions are off.");
              if (result.ok) setLeft([]);
              return result.ok ? null : why(result.error);
            }}
            onClose={() => setStopping(false)}
          >
            <p>Workflow jobs that name one of the labels wait on GitHub until you turn this on again or change their label. GitHub cancels a job that waits for 24 hours.</p>
          </Confirm>
        ) : null}
      </Suspense>
    </div>
  );
}
