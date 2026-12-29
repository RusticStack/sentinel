/**
 * What the owner of a deployment looks at: `POST /__fake/ninety`. Ninety repositories in three accounts, two weeks of
 * runs on four machines, and thirty more repositories of one account on GitHub that are not added yet.
 */
import type { RepositorySync } from "../../src/api/work.ts";
import type { GithubRepository } from "../../src/api/sources.ts";
import { FAILED, type HeldRun, job, keep, type Origin, PLACES, pull, push, runId, schedule, usual, type World, world } from "./data.ts";
import type { Office } from "./office.ts";
import { fromGithub, NO_PIPELINE, pipeline } from "./sources.ts";

export interface Ninety {
  /** Looks through the eyes of somebody who may only read, in one of the organizations. */
  as?: "reader";
  /** Repositories of acme beside the ninety, which never ran. */
  more?: number;
}

const MINUTE = 60_000;
const DAY = 86_400_000;
const GIB = 2 ** 30;

const words = (text: string) => text.split(" ");
/** By account, the ones used last first. */
const NAMES: Record<string, string[]> = {
  acme: words(
    "shop checkout-api storefront design-system search billing warehouse-sync mobile-app admin-console gateway identity notifications image-proxy feature-flags price-engine payments ledger returns loyalty recommendations terraform cluster-config runbooks data-pipelines analytics-events etl-orders email-templates translations help-center status-page load-tests browser-tests api-schemas sdk-typescript sdk-python sdk-go release-tools commit-lint docs careers-site brand-assets",
  ),
  northwind: words("orders catalog freight tracking-app customs-forms route-planner driver-app depot-screens invoicing edi-bridge label-printer rates-api geo-index partner-portal audit-export sms-gateway telemetry fleet-map scanner-firmware website handover-notes container-images shared-actions renovate-config legacy-import timetable vessel-watch claims reports-builder open-data"),
  dana: words("dotfiles homelab blog recipes keyboard-firmware photo-sorter advent-of-code tiny-http garden-sensors reading-list invoice-maker chess-bot weather-panel notes-sync resume old-website font-tools cron-runner playground"),
};
/** Runs a repository has had, by its place in the list of its account. The last ones have none. */
const STARTED: Record<string, number> = { acme: 33, northwind: 22, dana: 13 };
/** On GitHub and not added. The first have a pipeline. */
const MORE = words(
  "webhook-relay stock-forecast gift-cards store-locator size-guide voucher-api outlet-shop b2b-portal supplier-feed product-photos seo-tools consent-banner ab-testing cart-recovery review-import tax-tables shipping-labels pos-terminal kiosk-ui staff-app shift-planner expense-tool contract-archive meeting-rooms onboarding-guide security-scans dependency-report infra-costs dns-zones backup-checks",
);
const WITH_PIPELINE = 9;
export const LAST_PUSH = runId(5001);
export const DEPLOYED = runId(5002);
const WORK: [subject: string, author: string][] = [
  ["Read the price from the new service", "Dana Okafor"],
  ["Bump the toolchain", "renovate[bot]"],
  ["Say why an address was refused", "Mina Haddad"],
  ["Keep the cart when the session ends", "Rui Tavares"],
  ["Remove the old export", "Ines Carvalho"],
];

export function ninety(state: World, books: Office, { as, more = 0 }: Ninety = {}): void {
  const now = Date.now();
  const ago = (minutes: number) => now - minutes * MINUTE;
  const idOf = (slug: string, name: string) => `repo_${slug}_${name}`;
  state.repositories = Object.fromEntries(Object.entries(NAMES).map(([slug, names]) => [slug, names.map((name) => ({ id: idOf(slug, name), name }))]));
  for (let i = 1; i <= more; i++) state.repositories.acme!.push({ id: idOf("acme", `old-${i}`), name: `old-${i}` });
  for (const [tenant, repositories] of Object.entries(state.repositories)) for (const { id, name } of repositories) PLACES[id] = { tenant, name };
  for (const map of [state.runs, state.pipelines, state.artifacts, state.reasons, state.usual]) map.clear();

  // By repository, counted down: the newest is added first.
  const numbers: Record<string, number> = {};
  let n = 5000;
  const add = (repository: string, is: HeldRun["state"], minutes: number, origin: Origin, seconds = 60) => {
    const [slug = "", name = ""] = repository.split("/");
    const made = usual(++n, idOf(slug, name), is, ago(minutes), origin, seconds);
    made.number = numbers[repository] = (numbers[repository] ?? 240 + (name.length * 37) % 160) - 1;
    state.runs.set(made.id, { run: made, version: 1 });
    keep(state, made);
    return made;
  };
  add("acme/checkout-api", "failed", 6, push("main", "Take the voucher off before the tax", "Dana Okafor"), 71);
  const deployed = add("acme/shop", "passed", 19, push("main", "Show the delivery date in the cart", "Dana Okafor"), 96);
  deployed.jobs.push(job(50023, "deploy", "passed", deployed.created_ms, [152, 153, 158, 187, 189]));
  state.artifacts.set(DEPLOYED, world().artifacts.get(FAILED)!.map((each, i) => ({ ...each, run: DEPLOYED, job: deployed.jobs[0]!.id, attempt: deployed.jobs[0]!.attempt!, name: ["release-binaries", "test-report"][i]!, ...(i ? {} : { state: "captured", failure: null }) })));
  add("northwind/orders", "active", 1.5, push("main", "Split an order by warehouse", "Dana Okafor"));
  add("acme/storefront", "active", 2.2, pull(311, "faster-search", "Search while typing", "mina-h"));
  add("acme/billing", "failed", 8.3 * 1440, push("fix/invoice-rounding", "Round each line and not the sum", "Dana Okafor"), 55);
  add("acme/billing", "passed", 8.1 * 1440, push("fix/invoice-rounding", "Round each line and not the sum", "Dana Okafor"), 58);

  for (const [slug, names] of Object.entries(NAMES)) {
    for (const [i, name] of names.slice(0, STARTED[slug]).entries()) {
      const often = Math.max(3, 16 - i);
      for (let k = 0; k < often; k++) {
        const minutes = 30 + i * 47 + (i > 20 ? i * 900 : 0) + k * (260 + i * 90);
        const [subject, author] = WORK[(i + k) % WORK.length]!;
        const change = k % 4 === 2;
        // Two default branches stay red, and some runs fail on the way.
        const is = (k === 0 && (i === 11 || (slug === "northwind" && i === 4))) || (i + k * 5) % 23 === 7 ? "failed" : k % 19 === 18 ? "canceled" : "passed";
        const origin = change ? pull(90 + i * 3 + k, subject.toLowerCase().replaceAll(" ", "-"), subject, author.split(" ")[0]!.toLowerCase()) : i % 9 === 8 ? schedule : push("main", subject, author);
        add(`${slug}/${name}`, is, minutes, origin, 30 + ((i * 37) % 300) + ((k * 13) % 17));
      }
    }
  }

  const slugs = Object.keys(NAMES);
  state.tenants = slugs.map((slug) => ({ slug, role: "admin", kind: slug === "dana" ? "personal" : "organization", membership: "app" }));
  state.me.super_admin = true;
  state.me.stepped_up = true;
  // Whose App is installed is asked for no address: people sign in first there.
  books.settings.northwind = { ...books.settings.acme!, slug: "northwind" };
  books.settings.acme!.github_installation = true;
  const members = (books.members.northwind = structuredClone(books.members.acme!.slice(0, 3)));
  books.queue = Object.fromEntries(slugs.map((slug) => [slug, { jobs: [], total: 0, paused: null }]));

  // Four machines, all of them there.
  const [first, , arm] = books.workers;
  const size = (cores: number) => ({ cpu_millis: cores * 1000, memory_bytes: cores * 4 * GIB, disk_bytes: cores * 25 * GIB });
  const [firstHost] = books.hosts;
  books.workers = [
    { ...first!, name: "rack-1", capacity: size(32) },
    { ...structuredClone(first!), id: "wrk_ninety_2", name: "rack-2", capacity: size(32) },
    { ...structuredClone(first!), id: "wrk_ninety_3", name: "office", capacity: size(8), labels: ["egress"] },
    { ...structuredClone(first!), id: arm!.id, name: "arm", arch: "aarch64", capacity: size(16), labels: [] },
  ];
  books.hosts = books.workers.map(({ id, name, arch, capacity }) => ({ ...structuredClone(firstHost!), id, name, arch, host: { ...firstHost!.host, reported: { ...capacity!, disk_bytes: capacity!.disk_bytes! }, effective: { ...capacity!, disk_bytes: capacity!.disk_bytes! } } }));
  books.elsewhere = {};
  books.pools = [{ id: "pool_shared", name: "default", kind: "shared", owner: null, grants: slugs, shares: {}, hold_percent: 67, workers: 4 }];

  const { sources, storage } = books;
  sources.of = {};
  sources.pipelines = {};
  for (const [slug, names] of Object.entries(NAMES)) {
    for (const [i, name] of names.entries()) {
      sources.of[name] = fromGithub(name, 60_000 + i);
      sources.pipelines[name] = i < STARTED[slug]! ? pipeline() : NO_PIPELINE;
    }
  }
  const like = sources.github[0]!;
  sources.github = [...NAMES.acme!, ...MORE].map((name, i): GithubRepository => ({ ...like, id: 60_000 + i, full_name: `acme/${name}`, added: MORE.includes(name) ? null : name, pushed_ms: now - (i % 40) * 1.7 * DAY - 3 * MINUTE }));
  sources.installations[0]!.repositories = NAMES.acme!.length;
  for (const name of MORE.slice(0, WITH_PIPELINE)) sources.pipelines[name] = pipeline();

  const synced = books.sync[0]!;
  books.sync = NAMES.acme!.map((name, i): RepositorySync => ({ ...synced, id: idOf("acme", name), name, last_published_ms: i < STARTED.acme! ? ago(20 + i * 47) : null }));
  books.refusals = [];
  const [stored] = storage.repos;
  storage.repos = NAMES.acme!.map((name, i) => ({ ...stored!, id: idOf("acme", name), name, usage: { artifact_bytes: (i < STARTED.acme! ? 24 / (i + 1) : 0) * GIB, log_bytes: (i < STARTED.acme! ? 3 / (i + 1) : 0) * GIB, shared_cache_bytes: 0 }, policy: { ...storage.policy }, effective: storage.effective }));
  storage.largest = storage.largest.map((each, i) => ({ ...each, repo: ["shop", "mobile-app"][i]! }));
  storage.expiring.soonest = storage.expiring.soonest.map((each) => ({ ...each, repo: "mobile-app" }));
  books.secrets = { "": books.secrets[""]!, shop: (books.secrets.app ?? books.secrets.shop!).map((each) => ({ ...each, repo: idOf("acme", "shop") })) };
  books.allowed = { NPM_TOKEN: ["shop"], REGISTRY_LOGIN: [] };
  books.bindings = [];
  books.given = {};

  if (as === "reader") {
    state.tenants = [{ slug: "northwind", role: "reader", kind: "organization", membership: "app" }];
    state.repositories = { northwind: state.repositories.northwind! };
    Object.assign(state.me, { user: "usr_coworker", username: "sam", display_name: "Sam Whitlock", email: "sam@example.test", super_admin: false, stepped_up: false });
    members.push({ ...members[1]!, user: "usr_coworker", username: "sam", display_name: "Sam Whitlock", role: "reader" });
  }
}
