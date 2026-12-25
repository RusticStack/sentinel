"use client";
import { lazy, Suspense, useState } from "react";
import { count } from "@/lib/format";
import { Button } from "@/ui/button";
import { toast } from "@/ui/toast";
import { useChange, why } from "@/ui/use-change";

const Confirm = lazy(() => import("@/ui/confirm"));

export function SuspendOrResume({ slug, active }: { slug: string; active: boolean }) {
  const { busy, send, press } = useChange();
  const [asking, setAsking] = useState(false);
  const path = `/api/v1/admin/tenants/${encodeURIComponent(slug)}`;
  if (!active) {
    return (
      <Button busy={busy === "resume"} onClick={() => press("resume", `${path}/reactivate`, { body: {} }, `${slug} is active again. Its tokens and invitations have to be issued anew.`, `${slug} is still suspended.`)}>
        Reactivate<span className="sr-only"> {slug}</span>
      </Button>
    );
  }
  return (
    <>
      <Button onClick={() => setAsking(true)}>
        Suspend<span className="sr-only"> {slug}</span>
      </Button>
      <Suspense fallback={null}>
        {asking ? (
          <Confirm
            title={`Suspend ${slug}?`}
            action="Suspend"
            keep="Keep it active"
            onConfirm={async () => {
              const result = await send<{ tokens_revoked: number; jobs_canceled: number; jobs_cancel_requested: number }>("suspend", `${path}/suspend`, { body: {} });
              if (!result.ok) return why(result.error);
              const { tokens_revoked, jobs_canceled, jobs_cancel_requested } = result.value;
              toast("done", `${slug} is suspended: ${count(jobs_canceled + jobs_cancel_requested, "job")} stopped, ${count(tokens_revoked, "token")} revoked.`);
              return null;
            }}
            onClose={() => setAsking(false)}
          >
            <p>Its members lose access at once and its running jobs are canceled. Its tokens and open invitations are revoked for good: reactivating it does not bring them back.</p>
            <p className="mt-2">Runs, logs, artifacts and settings stay.</p>
          </Confirm>
        ) : null}
      </Suspense>
    </>
  );
}
