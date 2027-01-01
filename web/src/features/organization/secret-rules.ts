import type { Secret } from "@/api/administration.ts";

/** The controller's bounds for one secret. */
export const MAX_SECRET_BYTES = 65_536;
/** Shorter values are refused: they could not be kept out of a job's log. */
export const LEAST_DELIVERED = 4;

export function nameProblem(name: string): string | null {
  if (!name) return "Enter a name.";
  if (!/^[A-Z_][A-Z0-9_]{0,63}$/.test(name)) return "Use capital letters, digits and underscores, such as DEPLOY_TOKEN, and do not start with a digit.";
  return null;
}

export function valueProblem(value: string): string | null {
  const bytes = new TextEncoder().encode(value).length;
  if (!bytes) return "Enter the value.";
  if (bytes < LEAST_DELIVERED) return "Use at least 4 characters. A shorter value could not be hidden in logs.";
  return bytes > MAX_SECRET_BYTES ? "A value can have at most 64 KiB." : null;
}

/** The version a change must name: what is there now, or 0 for a name that is new or was deleted. */
export function expectedVersion(name: string, existing: Secret[]): number {
  const known = existing.find((secret) => secret.name === name);
  return known?.active ? known.version : 0;
}

/** The names typed for an import, or null for all; GitHub keeps them in capitals. */
export function importedNames(typed: string): { names: string[] | null; wrong: string | null } {
  const names = [...new Set(typed.toUpperCase().split(/[\s,]+/).filter(Boolean))];
  const wrong = names.find((name) => nameProblem(name));
  if (wrong) return { names: null, wrong: `${wrong} cannot be a name here. Use capital letters, digits and underscores, at most 64.` };
  if (names.length > 200) return { names: null, wrong: "One import takes at most 200 names." };
  return { names: names.length ? names : null, wrong: null };
}
