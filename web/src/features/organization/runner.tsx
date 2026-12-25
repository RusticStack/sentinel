"use client";
import { lazy, Suspense, useState } from "react";
import type { RunnerSwitched } from "@/api/administration";
import type { Fault } from "@/api/loaded";
import { Button } from "@/ui/button";
import { Callout } from "@/ui/callout";
import { useChange, why } from "@/ui/use-change";

const Confirm = lazy(() => import("@/ui/confirm"));

const PERMISSIONS: Record<string, string> = {
  actions: "Actions (read)",
  administration: "Administration (read and write)",
  organization_self_hosted_runners: "Self-hosted runners of the organization (read and write)",
};
const permissions = (missing: string[]) => missing.map((name) => PERMISSIONS[name] ?? name).join(", ");

function refusal(fault: Fault): string {
  const { reason, missing } = fault.details ?? {};
  if (Array.isArray(missing)) return `The GitHub App lacks permissions: ${permissions(missing.map(String))}. Grant them on GitHub, then try again.`;
  if (reason === "not_configured") return "The GitHub App is not installed for this organization. Install it first, then try again.";
  if (reason === "no_private_repository") return "None of its repositories is private on GitHub, so there is nothing this could serve.";
  return why(fault);
}

export function RunnerSwitch({ slug, enabled, missing }: { slug: string; enabled: boolean; missing: string[] }) {
  const { busy, send } = useChange();
  const [error, setError] = useState<string | null>(null);
  const [left, setLeft] = useState<string[]>([]);
  const [stopping, setStopping] = useState(false);
  const path = `/api/v1/tenants/${encodeURIComponent(slug)}/runner-mode`;

  async function start() {
    setError(null);
    const result = await send<RunnerSwitched>("start", path, { body: { enabled: true } }, "Jobs with the labels below come to your workers from now on.");
    if (result.ok) setLeft(result.value.refused);
    else setError(refusal(result.error));
  }

  return (
    <div className="space-y-3">
      {missing.length && !error ? <Callout tone="warn" title="The GitHub App lacks permissions.">{`${permissions(missing)}. Grant them on GitHub ${enabled ? "or jobs will not come here" : "before you turn this on"}.`}</Callout> : null}
      {enabled ? (
        <Button look="danger" onClick={() => setStopping(true)}>
          Turn off
        </Button>
      ) : (
        <Button look="primary" busy={busy === "start"} onClick={start}>
          {busy === "start" ? "Turning on…" : "Turn on"}
        </Button>
      )}
      <p role="alert" className="text-fail empty:hidden">
        {error}
      </p>
      {left.length ? <p role="status">Not served, because GitHub does not call them private: {left.join(", ")}.</p> : null}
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
