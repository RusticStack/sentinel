import type { StorageLimits, StoragePolicy } from "@/api/administration.ts";
import { amount, DAY, GIB, type Parsed, shown } from "../../lib/amounts.ts";

export type LimitField = "quota" | "logs" | "artifacts" | "soft" | "hard";

/**
 * How the quota is stated. "No limit" is a value of its own, stored as 0, and never the same as saying nothing: an
 * organization that says nothing follows the platform when that changes, one without a limit does not.
 */
export type QuotaChoice = "inherit" | "none" | "own";

export const quotaChoice = ({ quota_bytes }: StoragePolicy): QuotaChoice => (quota_bytes === null ? "inherit" : quota_bytes === 0 ? "none" : "own");

export interface LimitTexts {
  choice: QuotaChoice;
  quota: string;
  logs: string;
  artifacts: string;
  soft: string;
  hard: string;
}

export const limitTexts = (policy: StoragePolicy): LimitTexts => ({
  choice: quotaChoice(policy),
  quota: policy.quota_bytes ? shown(policy.quota_bytes, GIB) : "",
  logs: policy.log_retention_ms === null ? "" : shown(policy.log_retention_ms, DAY),
  artifacts: policy.artifact_retention_ms === null ? "" : shown(policy.artifact_retention_ms, DAY),
  soft: policy.soft_percent === null ? "" : String(policy.soft_percent),
  hard: policy.hard_percent === null ? "" : String(policy.hard_percent),
});

/** What a retention may be, whoever sets it. */
const LEAST_KEPT = 3_600_000;
const MOST_KEPT = 366 * DAY;

export interface LimitBody {
  quota_bytes: number | null;
  log_retention_secs: number | null;
  artifact_retention_secs: number | null;
  soft_percent?: number | null;
  hard_percent?: number | null;
}

/**
 * Reads the form. `above` are the limits that hold when nothing is set here. A repository may only go below them, so
 * for one they are the most; an organization's thresholds may not pass them either.
 */
export function readLimits(texts: LimitTexts, current: StoragePolicy, above: StorageLimits, repository: boolean): { body: LimitBody; problems: Partial<Record<LimitField, string>> } {
  const problems: Partial<Record<LimitField, string>> = {};
  const own = (field: LimitField, parsed: Parsed) => {
    if (parsed.ok) return parsed.value;
    problems[field] = parsed.error;
    return null;
  };
  const kept = (field: "logs" | "artifacts", stored: number | null, most: number) => {
    if (!texts[field].trim()) return null;
    const ms = own(field, amount(texts[field], { unit: DAY, least: LEAST_KEPT, most: repository ? most : MOST_KEPT, current: stored }));
    return ms === null ? null : Math.round(ms / 1000);
  };
  const share = (field: "soft" | "hard", most: number) => (texts[field].trim() ? own(field, amount(texts[field], { unit: 1, least: 1, most, whole: true })) : null);

  let quota: number | null = null;
  if (texts.choice === "none") quota = 0;
  else if (texts.choice === "own") {
    const most = repository && above.tenant_quota_bytes ? above.tenant_quota_bytes : undefined;
    quota = own("quota", amount(texts.quota, { unit: GIB, least: GIB / 1000, most, current: current.quota_bytes }));
  }
  const body: LimitBody = {
    quota_bytes: quota,
    log_retention_secs: kept("logs", current.log_retention_ms, above.log_retention_ms),
    artifact_retention_secs: kept("artifacts", current.artifact_retention_ms, above.artifact_retention_ms),
  };
  if (!repository) {
    body.soft_percent = share("soft", above.soft_percent);
    body.hard_percent = share("hard", above.hard_percent);
    if (body.soft_percent && body.hard_percent && body.soft_percent > body.hard_percent) problems.soft = "Warn before new artifacts are refused, not after.";
  }
  return { body, problems };
}
