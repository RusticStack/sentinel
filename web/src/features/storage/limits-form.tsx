"use client";
import { type SubmitEvent, useState } from "react";
import type { StorageLimits, StoragePolicy } from "@/api/administration";
import { days } from "@/lib/amounts";
import { bytes } from "@/lib/format";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { useProblems } from "@/ui/problems";
import { Choices, Form } from "@/ui/form-parts";
import { useChange, why } from "@/ui/use-change";
import { type LimitField, limitTexts, type QuotaChoice, readLimits } from "./policy";

/** `above` are the limits that hold where this says nothing: the platform's, or for a repository its organization's. */
export function LimitsForm({ path, subject, policy, above, repository = false }: { path: string; subject: string; policy: StoragePolicy; above: StorageLimits; repository?: boolean }) {
  const { busy, send } = useChange();
  const { form, problems, show } = useProblems<LimitField>();
  const texts = limitTexts(policy);
  const [choice, setChoice] = useState<QuotaChoice>(texts.choice);
  const whose = repository ? "the organization's" : "the platform's";
  const total = above.tenant_quota_bytes ? bytes(above.tenant_quota_bytes) : "no limit";

  async function submit(event: SubmitEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    const typed = (name: LimitField) => String(data.get(name) ?? "");
    const { body, problems } = readLimits({ choice, quota: typed("quota"), logs: typed("logs"), artifacts: typed("artifacts"), soft: typed("soft"), hard: typed("hard") }, policy, above, repository);
    if (!show(problems)) return;
    const result = await send("limits", path, { method: "PUT", body }, `The limits of ${subject} are saved.`);
    if (!result.ok) show({ form: why(result.error) });
  }

  const own = (
    <span className="flex items-center gap-2">
      <input
        name="quota"
        inputMode="decimal"
        autoComplete="off"
        aria-label="Quota in GiB"
        aria-invalid={problems.quota ? true : undefined}
        aria-describedby={problems.quota ? "quota-error" : undefined}
        defaultValue={texts.quota}
        onFocus={() => setChoice("own")}
        className="field w-28!"
      />
      GiB
    </span>
  );

  return (
    <Form ref={form} label={`Storage limits of ${subject}`} onSubmit={submit} error={problems.form}>
      <div>
        <Choices
          legend="It may store"
          name="choice"
          chosen={choice}
          onChoose={(value) => setChoice(value as QuotaChoice)}
          options={[
            { value: "inherit", label: repository ? `As much as the organization has left (${total} in all)` : `What the platform gives everybody (${total})` },
            ...(repository ? [] : [{ value: "none", label: "As much as the disk holds, whatever the platform gives everybody" }]),
            { value: "own", label: "At most", more: own },
          ]}
        />
        {problems.quota ? (
          <p id="quota-error" className="mt-1 text-small text-fail">
            {problems.quota}
          </p>
        ) : null}
      </div>
      <div className="grid grid-cols-[repeat(auto-fill,minmax(13rem,1fr))] gap-4">
        <Field label="Keep logs, days" hint={`Empty: ${days(above.log_retention_ms)}, ${whose} value.`} error={problems.logs}>
          {(wiring) => <input {...wiring} name="logs" inputMode="decimal" autoComplete="off" defaultValue={texts.logs} className="field" />}
        </Field>
        <Field label="Keep artifacts at most, days" hint={`Empty: ${days(above.artifact_retention_ms)}, ${whose} value.`} error={problems.artifacts}>
          {(wiring) => <input {...wiring} name="artifacts" inputMode="decimal" autoComplete="off" defaultValue={texts.artifacts} className="field" />}
        </Field>
        {repository ? null : (
          <>
            <Field label="Warn at, % of the quota" hint={`Empty: ${above.soft_percent}%, which is also the most.`} error={problems.soft}>
              {(wiring) => <input {...wiring} name="soft" inputMode="numeric" autoComplete="off" defaultValue={texts.soft} className="field" />}
            </Field>
            <Field label="Refuse at, % of the quota" hint={`Empty: ${above.hard_percent}%, which is also the most.`} error={problems.hard}>
              {(wiring) => <input {...wiring} name="hard" inputMode="numeric" autoComplete="off" defaultValue={texts.hard} className="field" />}
            </Field>
          </>
        )}
      </div>
      <p className="max-w-prose text-small text-quiet">Keeping things for a shorter time also counts for what is stored already: older logs and artifacts are deleted for good within minutes.</p>
      <Button type="submit" look="primary" busy={busy === "limits"}>
        {busy === "limits" ? "Saving…" : "Save limits"}
      </Button>
    </Form>
  );
}
