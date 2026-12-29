import type { BoundSource, Delivery } from "@/api/sources";

/** Every branch and every tag, which is what a new source allows. */
const EVERY = ["refs/heads/*", "refs/tags/*"];

/** "main, release/*, tags/v*", as people write names of branches and tags. */
export const refsText = (refs: string[]) => (EVERY.every((each) => refs.includes(each)) ? "" : refs.map((ref) => ref.replace(/^refs\/heads\//, "").replace(/^refs\//, "")).join(", "));

export function refsSentence(refs: string[]): string {
  if (EVERY.every((each) => refs.includes(each))) return "Every branch and tag";
  return refs.map((ref) => (ref.startsWith("refs/tags/") ? `tag ${ref.slice(10)}` : ref.replace(/^refs\/heads\//, ""))).join(", ") || "None";
}

/** The refs a person named, or null where one of them cannot be a name. */
export function refsOf(text: string): string[] | null {
  const names = text.split(/[\s,]+/).filter(Boolean);
  // `*` stands only at the end; the rest is what Git refuses in a name.
  if (names.some((name) => /\*./.test(name) || /[~^:?[\\]|\.\.|\/\/|^\/|\/$/.test(name))) return null;
  return names.map((name) => (name.startsWith("refs/") ? name : name.startsWith("tags/") ? `refs/${name}` : `refs/heads/${name}`));
}

/** Refs that may be none at all, for a person to change. Nothing stands for the default. */
export const writersText = ({ refs, chosen }: NonNullable<BoundSource["write_refs"]>) => (!chosen ? "" : refs.map((ref) => ref.replace(/^refs\/heads\//, "").replace(/^refs\/tags\//, "tags/")).join(", ") || "none");

/** What a person typed there: `null` is the default, `undefined` cannot be a name. */
export const writersOf = (text: string): string[] | null | undefined => (!text.trim() ? null : text.trim().toLowerCase() === "none" ? [] : (refsOf(text) ?? undefined));

export const everyRefOr = (refs: string[]) => (refs.length ? refs : EVERY);

export const REFS_PROBLEM = "Separate the names with commas. A * may only end a name, as in release/*.";
export const PATH_PROBLEM = "Enter a path inside the repository, such as .sentinel.yml.";
export const pathProblem = (path: string) => (!path || path.startsWith("/") || path.split("/").includes("..") ? PATH_PROBLEM : undefined);

export const INTERVALS = [
  [10_000, "10 seconds"],
  [60_000, "minute"],
  [300_000, "5 minutes"],
  [900_000, "15 minutes"],
  [3_600_000, "hour"],
  [86_400_000, "day"],
] as const;
export const every = (ms: number) => INTERVALS.find(([each]) => each === ms)?.[1] ?? `${Math.round(ms / 1000)} seconds`;

export interface Remote {
  address: string;
  transport: "https" | "ssh";
  host: string;
  port: string | null;
  /** The last part of the path, as a repository may be named here. */
  name: string;
}

/** An address as it is typed or copied. `git@host:path`, which Git takes too, becomes the address the controller takes. */
export function remoteOf(typed: string): Remote | null {
  const text = typed.trim();
  const short = /^([\w.-]+)@([\w.-]+):(?!\/\/)\/?(.+)$/.exec(text);
  const address = short ? `ssh://${short[1]}@${short[2]}/${short[3]}` : text;
  const parts = /^(https|ssh):\/\/(?:([^/@:\s]+)@)?([\w.-]+|\[[0-9a-f:]+\])(?::(\d+))?\/([^\s?#]+)$/i.exec(address);
  if (!parts) return null;
  const transport = parts[1]!.toLowerCase() as Remote["transport"];
  // A user belongs to an SSH address and nowhere else: an HTTPS address with one often has a token in it.
  if ((transport === "ssh") !== Boolean(parts[2])) return null;
  const last = parts[5]!.replace(/\/+$/, "").split("/").at(-1)!;
  return { address, transport, host: parts[3]!, port: parts[4] ?? null, name: last.replace(/\.git$/, "").replaceAll(/[^A-Za-z0-9._-]+/g, "-").slice(0, 128) };
}

/** Where a person finds it, without the protocol: "github.com/acme/app". */
export const place = ({ remote }: BoundSource) => remote.replace(/^(https|ssh):\/\/([^/@]+@)?/, "").replace(/\.git$/, "");

const REASONS: Record<string, string> = {
  no_pipeline: "No pipeline file at this commit",
  no_trigger: "The pipeline has no trigger for it",
  pipeline_invalid: "The pipeline does not compile",
  pipeline_too_large: "The pipeline file is too large",
  pipelines_refused: "Some of its pipelines were refused",
  image_unresolved: "An image was not found",
  registry_unreachable: "The image registry did not answer",
  source_unavailable: "The repository could not be read",
  source_too_large: "Reading the commit takes too much. On an SSH server of your own, set AcceptEnv GIT_PROTOCOL",
  commit_not_on_ref: "The commit is no longer on its branch or tag",
  storage_full: "Waits: the disk of Sentinel is too full to read a repository",
  resolution_attempts: "Given up after several tries",
  binding_revoked: "The repository was removed",
  destination_refused: "This Git server is no longer allowed",
  tenant_suspended: "The organization is suspended",
  ref_not_allowed: "This branch or tag may not build",
  ref_deleted: "Deleted, and no pipeline runs for that",
  no_ref: "It names no branch or tag",
  pr_closed: "The pull request was closed",
  pull_request_dropped: "Not tested: the pull request takes `pull_request` out of the pipeline",
  fork_pr: "Not tested: it comes from a fork. Push its branch to this repository",
  own_token: "A job did this with its token",
  app_permission: "The GitHub App lacks a permission its jobs ask for",
  pusher_unknown: "Nobody says who made or deleted this, and its jobs could push",
  pr_action: "Nothing to build in this change of the pull request",
  merge_unavailable: "Not tested: the pull request has conflicts. Resolve them and push",
  merge_unanswered: "Not tested: GitHub did not say in time whether the pull request can be merged. Re-run its check on GitHub, or push",
  duplicate: "This commit has a run already",
  superseded: "A newer push came first",
  unsupported_event: "Sentinel does not use this event",
};

/** What waits for another server, and what makes the wait shorter. */
export const waitsFor = (detail: string | null) => (/limits how often/.test(detail ?? "") ? "A login, or a mirror of your own, has a limit of its own." : "It starts by itself once that server answers.");

/** Why GitHub's webhooks do not arrive, by the words of its page about troubleshooting them. */
export function undeliveredBecause(status: string | null, code: number | null): string {
  const said = (status ?? "").toLowerCase();
  if (/certificate/.test(said)) return "GitHub does not trust the certificate there. It has to come from a public authority, with its whole chain.";
  if (/failed to connect/.test(said)) return "GitHub finds nothing there. The name has to resolve on the internet, and port 443 has to be open to GitHub.";
  if (/timed out/.test(said)) return "Nothing answered GitHub in time. Mostly a firewall drops what comes from the internet, or the name points to a private address.";
  if (code === 401 || code === 403) return "Something in front of Sentinel, such as a sign-in or a filter, turns GitHub away. It has to let that address through.";
  if (code === 404) return "Another server answers there, or a proxy does not pass that address on.";
  if (code && code >= 500) return "A proxy answers there, but does not reach Sentinel.";
  return "That address has to answer GitHub from the internet.";
}

/** What an event became, where it did not become a run. */
export function outcomeOf({ state, reason, next_attempt_ms = null }: Pick<Delivery, "state" | "reason"> & { next_attempt_ms?: number | null }): string {
  if (!reason && next_attempt_ms) return "Waits for another server";
  if (reason) return REASONS[reason] ?? `${reason.charAt(0).toUpperCase()}${reason.slice(1).replaceAll("_", " ")}`;
  return { pending: "Being read", ready: "About to start", ignored: "Nothing to do", failed: "Failed", dispatched: "Started a run" }[state];
}
