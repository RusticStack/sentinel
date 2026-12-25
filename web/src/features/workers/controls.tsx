"use client";
import { lazy, type SubmitEvent, Suspense, useState } from "react";
import type { HostPolicy, HostView } from "@/api/administration";
import { count } from "@/lib/format";
import { Button } from "@/ui/button";
import { useProblems } from "@/ui/problems";
import { Form } from "@/ui/form-parts";
import { useChange, why } from "@/ui/use-change";
import { type PolicyField, policyTexts, readPolicy } from "./policy";
import { PolicyFields, textsOf } from "./policy-fields";

const Confirm = lazy(() => import("@/ui/confirm"));

/** What a removal ends, said before it is asked for. */
export function RemoveWorker({ id, name, jobs }: { id: string; name: string; /** Null when it cannot be read. */ jobs: number | null }) {
  const { send } = useChange();
  const [asking, setAsking] = useState(false);
  return (
    <>
      <Button look="danger" onClick={() => setAsking(true)}>
        Remove<span className="sr-only"> {name}</span>
      </Button>
      <Suspense fallback={null}>
        {asking ? (
          <Confirm
            title={`Remove ${name}?`}
            action="Remove worker"
            onConfirm={async () => {
              const result = await send("remove", `/api/v1/admin/workers/${id}/uninstall`, { body: {} }, `${name} is being removed.`);
              return result.ok ? null : why(result.error);
            }}
            onClose={() => setAsking(false)}
          >
            <p>
              It gets no new jobs from now on. {jobs ? `The ${count(jobs, "job")} it has ${jobs === 1 ? "is" : "are"} finished first.` : "Jobs it still has are finished first."} Then its identity is revoked for good: to come back, the
              machine has to be added again.
            </p>
            <p className="mt-2">Its files stay on the machine until you run there: sudo sentinel-worker uninstall</p>
          </Confirm>
        ) : null}
      </Suspense>
    </>
  );
}

export function DrainAndRemove({ id, name, draining, removing, jobs }: { id: string; name: string; /** Null when it cannot be read. */ draining: boolean | null; removing: boolean; jobs: number | null }) {
  const { busy, press } = useChange();
  if (removing) return null;
  return (
    <div className="flex flex-wrap gap-3">
      {draining !== true ? (
        <Button
          busy={busy === "drain"}
          onClick={() => press("drain", `/api/v1/workers/${id}/drain`, { body: {} }, `${name} takes no new jobs.`, `${name} still takes jobs.`)}
        >
          Drain
        </Button>
      ) : null}
      {draining !== false ? (
        <Button
          busy={busy === "resume"}
          onClick={() => press("resume", `/api/v1/workers/${id}/undrain`, { body: {} }, `${name} takes jobs again.`, `${name} is still draining.`)}
        >
          Resume
        </Button>
      ) : null}
      <RemoveWorker id={id} name={name} jobs={jobs} />
    </div>
  );
}

export function PolicyForm({ id, name, approved }: { id: string; name: string; approved: HostPolicy }) {
  const { busy, send } = useChange();
  const { form, problems, show } = useProblems<PolicyField>();

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const { policy, problems } = readPolicy(textsOf(new FormData(event.currentTarget)), approved);
    if (!show(problems)) return;
    const result = await send<HostView>("policy", `/api/v1/admin/workers/${id}/policy`, { method: "PUT", body: policy }, `The limits of ${name} are saved.`);
    if (!result.ok) show({ form: why(result.error) });
  }

  return (
    <Form ref={form} label={`Limits of ${name}`} onSubmit={submit} error={problems.form}>
      {/* Filled anew when somebody else's change arrives. */}
      <PolicyFields key={JSON.stringify(approved)} texts={policyTexts(approved)} problems={problems} />
      <Button type="submit" look="primary" busy={busy === "policy"}>
        {busy === "policy" ? "Saving…" : "Save limits"}
      </Button>
    </Form>
  );
}
