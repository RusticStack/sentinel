import type { HostPolicy } from "@/api/administration.ts";
import { amount, GIB, type Parsed, shown } from "../../lib/amounts.ts";

export type PolicyField = "cpu" | "memory" | "disk" | "priority";
export const PRIORITY = { least: -100, most: 100 };

/** What the form's fields show for a policy. An empty ceiling is none. */
export const policyTexts = (policy: HostPolicy): Record<PolicyField, string> => ({
  cpu: policy.cpu_millis === null ? "" : shown(policy.cpu_millis, 1000),
  memory: policy.memory_bytes === null ? "" : shown(policy.memory_bytes, GIB),
  disk: policy.disk_bytes === null ? "" : shown(policy.disk_bytes, GIB),
  priority: String(policy.priority),
});

/** Reads the fields. `current` is what they were filled from, so that a ceiling nobody touched is not rounded. */
export function readPolicy(texts: Record<PolicyField, string>, current: HostPolicy | null): { policy: HostPolicy; problems: Partial<Record<PolicyField, string>> } {
  const problems: Partial<Record<PolicyField, string>> = {};
  const ceiling = (field: PolicyField, unit: number, least: number, stored: number | null | undefined) => {
    if (!texts[field].trim()) return null;
    const parsed: Parsed = amount(texts[field], { unit, least, current: stored });
    if (parsed.ok) return parsed.value;
    problems[field] = parsed.error;
    return null;
  };
  const policy: HostPolicy = {
    cpu_millis: ceiling("cpu", 1000, 100, current?.cpu_millis),
    memory_bytes: ceiling("memory", GIB, GIB / 8, current?.memory_bytes),
    disk_bytes: ceiling("disk", GIB, GIB / 8, current?.disk_bytes),
    priority: 0,
  };
  if (texts.priority.trim()) {
    const parsed = amount(texts.priority, { unit: 1, whole: true, ...PRIORITY });
    if (parsed.ok) policy.priority = parsed.value;
    else problems.priority = parsed.error;
  }
  return { policy, problems };
}
