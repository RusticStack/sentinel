import type { PlatformSettings, Settings } from "@/api/administration.ts";
import { amount, DAY, GIB, shown } from "../../lib/amounts.ts";

/** A setting that is a number, as its field shows it. The keys are the controller's own names. */
export interface AmountRow {
  key: "backup.interval_secs" | "backup.keep" | "runners.group_id" | `storage.${keyof PlatformSettings["storage"]}`;
  label: string;
  hint?: string;
  unit: number;
  after: string;
  least: number;
  most?: number;
  whole?: boolean;
  /** 0 is "no limit", which is a choice of its own; `sized` where null follows the disk. */
  quota?: "sized" | "limit";
  /** Seconds, shown in hours where they are whole ones. */
  time?: boolean;
  /** What a smaller value deletes. */
  deletes?: "logs" | "artifacts";
}

const HOUR = 3600;
const SECONDS_OF_DAY = DAY / 1000;

export const STORAGE_ROWS: AmountRow[] = [
  { key: "storage.tenant_quota_bytes", label: "Each organization", hint: "Artifacts, uploads and logs. One can be given its own limit.", unit: GIB, after: "GiB", least: GIB / 1000, quota: "sized" },
  { key: "storage.personal_quota_bytes", label: "Each personal space", unit: GIB, after: "GiB", least: GIB / 1000, quota: "sized" },
  { key: "storage.quota_bytes", label: "Everybody together", unit: GIB, after: "GiB", least: GIB / 1000, quota: "limit" },
  { key: "storage.run_artifact_bytes", label: "Artifacts of one run", unit: GIB, after: "GiB", least: 2 ** 20, most: 1024 * GIB },
  { key: "storage.source_fetch_bytes", label: "Reading one commit", hint: "The most that is fetched of a repository to read its pipeline.", unit: 2 ** 20, after: "MiB", least: 16 * 2 ** 20, most: 64 * GIB },
  { key: "storage.log_retention_secs", label: "Keep logs for", unit: SECONDS_OF_DAY, after: "days", least: HOUR, most: 366 * SECONDS_OF_DAY, deletes: "logs" },
  { key: "storage.artifact_retention_secs", label: "Keep artifacts for", hint: "At most. A pipeline can ask for less.", unit: SECONDS_OF_DAY, after: "days", least: HOUR, most: 366 * SECONDS_OF_DAY, deletes: "artifacts" },
  { key: "storage.soft_percent", label: "Warn at", hint: "Of a limit. Its administrators get a message.", unit: 1, after: "%", least: 1, most: 100, whole: true },
  { key: "storage.hard_percent", label: "Refuse artifacts at", unit: 1, after: "%", least: 1, most: 100, whole: true },
];

export const BACKUP_ROWS: AmountRow[] = [
  { key: "backup.interval_secs", label: "Make one every", unit: 60, after: "min", least: 300, most: 604_800, time: true },
  { key: "backup.keep", label: "Keep the newest", hint: "Older ones are deleted after each backup. Of those made by hand the newest 3 stay as well.", unit: 1, after: "", least: 1, most: 1000, whole: true },
];

export const GROUP_ROWS: AmountRow[] = [{ key: "runners.group_id", label: "Runner group at GitHub", hint: "The number of the group in which the runners appear. One that admits public repositories gets none.", unit: 1, after: "", least: 1, whole: true }];

/** `sized`: follows the disk. `none`: no limit. `own`: what the field says. */
export interface Typed {
  choice: "sized" | "none" | "own";
  text: string;
}
export type AllTyped = Record<string, Typed>;

export function valueOf(settings: PlatformSettings, key: AmountRow["key"]): number | null {
  const [group, name] = key.split(".") as ["storage", "soft_percent"];
  return settings[group][name];
}

/** 21,600 s are 6 h rather than 360 min. */
const inHours = (secs: number | null) => secs !== null && secs > 0 && secs % HOUR === 0;

/** The row in the unit in which its value now is a plain number. */
export function rowOf(row: AmountRow, settings: Settings): AmountRow {
  return row.time && inHours(valueOf(settings.settings, row.key)) ? { ...row, unit: HOUR, after: "h" } : row;
}

/** An amount with its unit, as a sentence says it. */
export function inWords(row: AmountRow, value: number): string {
  const { unit, after } = row.time ? (inHours(value) ? { unit: HOUR, after: "h" } : { unit: 60, after: "min" }) : row;
  return `${shown(value, unit)}${after === "%" ? "%" : after ? ` ${after}` : ""}`;
}

/** An empty field stands for the default, which it shows as its placeholder. */
export function typedOf(row: AmountRow, { settings, defaults }: Settings): Typed {
  const value = valueOf(settings, row.key);
  if (value === null) return { choice: "sized", text: "" };
  if (row.quota && value === 0) return { choice: "none", text: "" };
  return { choice: "own", text: value === valueOf(defaults, row.key) ? "" : shown(value, row.unit) };
}

export interface ReadRows {
  /** A merge patch with only what changes; null when nothing does. */
  patch: Record<string, Record<string, number | null>> | null;
  problems: Record<string, string>;
  /** What a smaller value deletes, and how old it may get from then on. */
  deletes: { kind: "logs" | "artifacts"; ms: number }[];
  /** How backups are made from then on, where that deletes some sooner than now. */
  fewer: PlatformSettings["backup"] | null;
}

/** `rows` in the units in which they were typed, as `rowOf` gives them. */
export function readRows(rows: AmountRow[], typed: AllTyped, of: Settings): ReadRows {
  const problems: Record<string, string> = {};
  const deletes: ReadRows["deletes"] = [];
  const next: Record<string, number | null> = {};
  let patch: ReadRows["patch"] = null;
  for (const row of rows) {
    const now = valueOf(of.settings, row.key);
    const standard = valueOf(of.defaults, row.key);
    const { choice, text } = typed[row.key]!;
    let value: number | null;
    if (choice === "sized") value = null;
    else if (choice === "none") value = 0;
    else if (!text.trim() && !row.quota) value = standard;
    else {
      const parsed = amount(text, { unit: row.unit, least: row.least, most: row.most, whole: row.whole, current: now, say: row.time ? (value) => inWords(row, value) : undefined });
      if (!parsed.ok) {
        problems[row.key] = parsed.error;
        continue;
      }
      value = parsed.value;
    }
    next[row.key] = value;
    if (value === now) continue;
    const [group, name] = row.key.split(".") as [string, string];
    // Null takes a setting back to its default, so that it follows when the default changes.
    ((patch ??= {})[group] ??= {})[name] = value === standard ? null : value;
    if (row.deletes && value !== null && now !== null && value < now) deletes.push({ kind: row.deletes, ms: value * 1000 });
  }
  const [soft, hard] = [next["storage.soft_percent"], next["storage.hard_percent"]];
  if (soft && hard && soft > hard) problems["storage.soft_percent"] = "Warn before new artifacts are refused, not after.";
  const { backup } = of.settings;
  const made = { interval_secs: next["backup.interval_secs"] ?? backup.interval_secs, keep: next["backup.keep"] ?? backup.keep };
  // The rule of the controller.
  const fewer = made.keep < backup.keep || reachOf(made) < reachOf(backup) ? made : null;
  return { patch, problems, deletes, fewer };
}

/** How far back the oldest backup goes, in ms. */
export const reachOf = ({ interval_secs, keep }: PlatformSettings["backup"]) => interval_secs * keep * 1000;

/** The backups, the newest first, that are above `keep` once the next one is made. */
export const overNumber = <T>(backups: T[], keep: number): T[] => backups.slice(keep - 1);

/** `invalid storage.soft_percent` names the field that is wrong. */
export const refusedField = (message: string) => /^invalid ([a-z_.]+)/.exec(message)?.[1] ?? null;

export function destinationProblem(text: string): string | null {
  if (!text) return "Enter an address, such as https://git.example.com.";
  if (/^(https:\/\/[^/\s@]+|ssh:\/\/[^@/\s]+@[^/\s@]+)$/.test(text)) return null;
  return /^(https|ssh):\/\/[^\s]+\/./.test(text) || /^https:\/\/[^\s]+\/$/.test(text) ? "Leave out what comes after the server's name." : "Use https://git.example.com or ssh://git@git.example.com.";
}

export const domainProblem = (text: string) => (!text ? "Enter a mail domain, such as example.com." : /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(text) ? null : "Enter only the part after the @, in lower case.");

/** The organization of an `auto_join` entry. A bare domain has one named after it. */
export function joinOf(entry: string): { domain: string; organization: string; derived: boolean } {
  const [domain = "", organization] = entry.split("=");
  return { domain, organization: organization ?? domain.replaceAll(".", "-"), derived: organization === undefined };
}
