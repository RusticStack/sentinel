import { DAY } from "@/lib/amounts";

/** What a token may be given. */
export const SCOPES = [
  { value: "runs:read", label: "See runs", short: "see runs" },
  { value: "runs:write", label: "Start and cancel runs", short: "start and cancel runs" },
  { value: "logs:read", label: "Read logs", short: "read logs" },
  { value: "artifacts:read", label: "Download artifacts", short: "download artifacts" },
  { value: "artifacts:write", label: "Store artifacts", short: "store artifacts" },
  { value: "cache:read", label: "See cache use", short: "see cache use" },
  { value: "secrets:metadata", label: "See names of secrets", short: "see the names of secrets" },
  { value: "secrets:write", label: "Set secrets", short: "set secrets" },
];

/** "See runs, read logs". A scope without words here keeps its name. */
export function scopeWords(scope: string): string {
  const all = scope.split(" ").map((each) => SCOPES.find(({ value }) => value === each)?.short ?? each).join(", ");
  return all.charAt(0).toUpperCase() + all.slice(1);
}

/** The roles, in words for something that is not a person. It can never be an administrator. */
export const SERVICE_ROLES = [
  { value: "reader", label: "Reader", hint: "Sees the runs of the repositories it is given." },
  { value: "operator", label: "Operator", hint: "Sees the repositories it is given, and starts and cancels runs where its access includes it." },
];

/** Days a token can last. The controller takes up to 90. */
export const LASTS = [1, 7, 30, 90];
/** A token that ends within so long needs its successor now. */
export const SOON = 7 * DAY;

export const servicePath = (slug: string, user: string, rest: "grants" | "repos") => `/api/v1/tenants/${encodeURIComponent(slug)}/service-accounts/${user}/${rest}`;
