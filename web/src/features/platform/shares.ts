import type { Host, Share } from "@/api/administration.ts";
import { amount, cores, GIB, shown } from "../../lib/amounts.ts";
import { bytes } from "../../lib/format.ts";

/** Null where no worker has said its size yet. */
export type Room = Record<keyof Share, number | null>;

export const PARTS = [
  { key: "cpu_millis", label: "Cores", after: "", unit: 1000 },
  { key: "memory_bytes", label: "Memory", after: "GiB", unit: GIB },
  { key: "disk_bytes", label: "Disk", after: "GiB", unit: GIB },
] as const satisfies readonly { key: keyof Share; label: string; after: string; unit: number }[];

const each = <T>(value: (key: keyof Share) => T) => ({ cpu_millis: value("cpu_millis"), memory_bytes: value("memory_bytes"), disk_bytes: value("disk_bytes") });

/** What the smallest worker of the pool has, of each kind. A disk of 0 has not been measured. */
export function smallest(hosts: Host[], pool: string): Room {
  const sizes = hosts.filter((host) => host.pool === pool && host.host.effective.cpu_millis > 0).map(({ host }) => host.effective);
  return each((key) => sizes.reduce<number | null>((least, size) => (size[key] > 0 && (least === null || size[key] < least) ? size[key] : least), null));
}

/** What the shares leave of it. `without` is the one that is being changed. */
export function leftOf(room: Room, shares: Record<string, Share>, without?: string): Room {
  const others = Object.entries(shares).filter(([slug]) => slug !== without);
  return each((key) => (room[key] === null ? null : Math.max(0, others.reduce((left, [, share]) => left - share[key], room[key]))));
}

export function readShare(values: Record<string, string>, left: Room, now?: Share): { share: Share; problems: null } | { share: null; problems: Record<string, string> } {
  const problems: Record<string, string> = {};
  const share = { cpu_millis: 0, memory_bytes: 0, disk_bytes: 0 };
  for (const { key, unit } of PARTS) {
    const most = left[key];
    const parsed = most === 0 ? ({ ok: false, error: "Nothing is left." } as const) : amount(values[key] ?? "", { unit, least: unit / 1000, most: most ?? undefined, current: now?.[key] });
    if (parsed.ok) share[key] = parsed.value;
    else problems[key] = parsed.error;
  }
  return Object.keys(problems).length ? { share: null, problems } : { share, problems: null };
}

/** The same for each of `many`, in whole cores and GiB where there are enough. */
export const evenly = (room: Room, many: number): Room =>
  each((key) => {
    const { unit } = PARTS.find((part) => part.key === key)!;
    const part = (room[key] ?? 0) / many;
    return room[key] === null ? null : part >= unit ? Math.floor(part / unit) * unit : Math.floor(part);
  });

export const startOf = (share: Room, key: keyof Share, unit: number) => (share[key] ? shown(share[key], unit) : "");

/** "8 GiB": beside whole numbers a zero after the point says nothing. */
const size = (value: number) => bytes(value).replace(".0 ", " ");

export const shareWords = (share: Share) => [cores(share.cpu_millis), size(share.memory_bytes), `${size(share.disk_bytes)} disk`].join(", ");

export function roomWords(room: Room): string {
  const said = [room.cpu_millis === null ? null : cores(room.cpu_millis), room.memory_bytes === null ? null : `${size(room.memory_bytes)} memory`, room.disk_bytes === null ? null : `${size(room.disk_bytes)} disk`];
  return said.filter((each) => each !== null).join(", ");
}
