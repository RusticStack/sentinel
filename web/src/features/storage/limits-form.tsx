"use client";
import { type ReactNode, useRef, useState } from "react";
import type { StorageLimits, StoragePolicy } from "@/api/administration";
import { FormRow } from "@/components/form/form-row";
import { SaveBar } from "@/components/form/save-bar";
import { useChange, why } from "@/components/form/use-change";
import { type Problems, useForm } from "@/components/form/use-form";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { NativeSelect } from "@/components/ui/native-select";
import { days } from "@/lib/amounts";
import { bytes } from "@/lib/format";
import { type LimitTexts, limitTexts, type QuotaChoice, readLimits } from "./policy";

interface LimitsFormProps {
  path: string;
  subject: string;
  policy: StoragePolicy;
  /** The limits that hold where this says nothing: the platform's, or for a repository its organization's. */
  above: StorageLimits;
  /** What is kept now, to say what a shorter time deletes. */
  effective: StorageLimits;
  repository?: boolean;
}

export function LimitsForm({ path, subject, policy, above, effective, repository = false }: LimitsFormProps) {
  const { busy, send } = useChange();
  const texts = limitTexts(policy);
  const [now, setNow] = useState<LimitTexts>(texts);
  const amountInput = useRef<HTMLInputElement>(null);
  const { form, problems, setProblems } = useForm(async (): Promise<Problems | void> => {
    const { body, problems } = readLimits(now, policy, above, repository);
    if (Object.keys(problems).length) return problems;
    const result = await send("limits", path, { method: "PUT", body }, `The limits of ${subject} are saved.`);
    if (!result.ok) return { form: why(result.error) };
  });
  const whose = repository ? "the organization's" : "the platform's";
  const changed = (Object.keys(texts) as (keyof LimitTexts)[]).some((key) => now[key] !== texts[key] && (key !== "quota" || now.choice === "own"));
  const set = (part: Partial<LimitTexts>) => setNow((was) => ({ ...was, ...part }));

  /** Read as it would be saved, so that the warning is about what will happen. */
  const { body } = readLimits(now, policy, above, repository);
  const kept = [
    { what: "Logs", now: effective.log_retention_ms, next: body.log_retention_secs === null ? above.log_retention_ms : body.log_retention_secs * 1000, valid: !now.logs.trim() || body.log_retention_secs !== null },
    { what: "Artifacts", now: effective.artifact_retention_ms, next: body.artifact_retention_secs === null ? above.artifact_retention_ms : body.artifact_retention_secs * 1000, valid: !now.artifacts.trim() || body.artifact_retention_secs !== null },
  ].filter(({ now, next, valid }) => valid && next < now);
  const effect = kept.length ? `${kept.map(({ what, next }, i) => `${i ? what.toLowerCase() : what} older than ${days(next)}`).join(" and ")} are deleted for good within minutes.` : undefined;

  const unit = (field: "logs" | "artifacts" | "soft" | "hard", label: string, hint: string, applies: ReactNode, shows: number | string, after: string) => (
    <FormRow label={label} hint={hint} applies={applies} error={problems[field]}>
      {(wiring) => (
        <InputGroup className="w-36!">
          <InputGroupInput {...wiring} name={field} inputMode={after === "%" ? "numeric" : "decimal"} autoComplete="off" placeholder={String(shows)} value={now[field]} onChange={(event) => set({ [field]: event.target.value })} />
          {after}
        </InputGroup>
      )}
    </FormRow>
  );
  const inDays = (ms: number) => Math.round((ms / 86_400_000) * 1000) / 1000;

  return (
    <form {...form} aria-label={`Storage limits of ${subject}`}>
      <FormRow
        label="Most it may store"
        hint="Over it, new artifacts are refused. Nothing is deleted."
        applies={now.choice === "inherit" ? (repository ? `The organization's ${above.tenant_quota_bytes ? `${bytes(above.tenant_quota_bytes)} hold for all its repositories together.` : "has no limit either."}` : `Follows the platform when that changes.`) : now.choice === "none" ? "Whatever the platform gives everybody. The controller's disk is the limit." : null}
        error={problems.quota}
      >
        {(wiring) => (
          <>
            <NativeSelect
              {...wiring}
              name="choice"
              value={now.choice}
              onChange={(event) => {
                const choice = event.target.value as QuotaChoice;
                set({ choice });
                if (choice === "own") requestAnimationFrame(() => amountInput.current?.focus());
              }}
              className="w-56 max-sm:w-full"
            >
              <option value="inherit">{repository ? "No limit of its own" : `The platform's: ${above.tenant_quota_bytes ? bytes(above.tenant_quota_bytes) : "no limit"}`}</option>
              {repository ? null : <option value="none">No limit</option>}
              <option value="own">At most</option>
            </NativeSelect>
            {now.choice === "own" ? (
              <InputGroup className="w-36!">
                <InputGroupInput ref={amountInput} name="quota" inputMode="decimal" autoComplete="off" aria-label="Quota in GiB" aria-describedby={wiring["aria-describedby"]} aria-invalid={problems.quota ? true : undefined} value={now.quota} onChange={(event) => set({ quota: event.target.value })} />
                GiB
              </InputGroup>
            ) : null}
          </>
        )}
      </FormRow>
      {unit("logs", "Keep logs", "What jobs printed.", `Empty: ${days(above.log_retention_ms)}, ${whose} value.`, inDays(above.log_retention_ms), "days")}
      {unit("artifacts", "Keep artifacts at most", "A pipeline may ask for less. Pinned ones stay.", `Empty: ${days(above.artifact_retention_ms)}, ${whose} value.`, inDays(above.artifact_retention_ms), "days")}
      {repository ? null : (
        <>
          {unit("soft", "Warn at", "Administrators get a message.", `Empty: ${above.soft_percent}%, which is also the most.`, above.soft_percent, "%")}
          {unit("hard", "Refuse artifacts at", "", `Empty: ${above.hard_percent}%, which is also the most.`, above.hard_percent, "%")}
        </>
      )}
      <SaveBar
        action="Save limits"
        changed={changed}
        busy={busy === "limits"}
        effect={effect}
        problem={problems.form}
        onDiscard={() => {
          setNow(texts);
          setProblems({});
        }}
      />
    </form>
  );
}
