import type { SecretBinding } from "@/api/administration";

const tenant = (slug: string) => `/api/v1/tenants/${encodeURIComponent(slug)}`;

/** `repo` null: the secret is the whole organization's. */
export const secretPath = (slug: string, name: string, repo: string | null, rest = "") => `${tenant(slug)}/secrets/${name}${rest}${repo ? `?repo=${encodeURIComponent(repo)}` : ""}`;

export const bindingPath = (slug: string, repo: string, { name, job, step }: Pick<SecretBinding, "name" | "job" | "step">) =>
  `${tenant(slug)}/secret-bindings/${name}?${new URLSearchParams({ repo, ...(job ? { job } : null), ...(step ? { step } : null) })}`;

/** What a change of a secret names: the version it was made from, and itself, so that a request sent twice is done once. */
export const once = (version: number) => ({ "if-match": String(version), "idempotency-key": `web-${crypto.randomUUID()}` });

/** The words for a change that lost to somebody else's; the list behind it is read again by then. */
export const MOVED = "Somebody else changed this secret in the meantime. Look at the list again, then repeat this.";

/** "every job", "deploy", "deploy, step push". */
export const receiver = ({ job, step }: Pick<SecretBinding, "job" | "step">) => (job ? (step ? `${job}, step ${step}` : job) : "every job that names it");
