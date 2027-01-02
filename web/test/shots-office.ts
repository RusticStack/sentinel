/** Pictures of the pages about waiting work, machines, history, organizations and the platform. */
import type { Page } from "@playwright/test";
import { confirmed } from "./browser/final.ts";
import { FAILED_ATTEMPT, attemptId } from "./fake/data.ts";
import { BOT, importOf, DRAINING_WORKER, HIDDEN_WORKER, REMOTE_WORKER } from "./fake/office.ts";

interface Shot {
  path: string;
  before?: () => Promise<unknown>;
  then?: (page: Page) => Promise<unknown>;
  whole?: boolean;
}

export function officeShots(fake: (what: string, body?: object) => Promise<unknown>): Record<string, Shot> {
  const admin = () => fake("office", { admin: true });
  const platform = () => fake("office", { admin: true, platform: true });
  const past = () => fake("history");
  const press = (name: string | RegExp) => (page: Page) => page.getByRole("button", { name }).first().click();
  const command = async (page: Page) => {
    await page.getByRole("radio", { name: /^Yes/ }).first().check();
    await press("Create command")(page);
  };
  const byHand = async (page: Page) => {
    await press("Import from GitHub Actions")(page);
    await press("Do it by hand instead")(page);
  };
  const whole = true;
  const shorter = async (page: Page) => {
    await page.getByLabel("Keep logs", { exact: true }).fill("7");
    await page.getByLabel("Keep artifacts at most", { exact: true }).fill("14");
    await press("Save limits")(page);
    await page.getByText(/in \d+ runs/).first().waitFor();
  };
  const fewer = async (page: Page) => {
    await page.getByLabel("Keep the newest").fill("2");
    await press("Save schedule")(page);
    await page.getByText(/of 3 backups/).waitFor();
  };
  const org = (section: string, before = admin, then?: Shot["then"]): Shot => ({ path: `/organizations/acme${section}`, whole, before, then });
  return {
    queue: { path: "/queue", whole },
    "queue-paused": { path: "/queue?org=acme", whole, before: async () => fake("office", { set: { queue: { acme: { jobs: [], total: 0, paused: "disk_below_watermark" } } } }) },
    "queue-broken": { path: "/queue", before: () => fake("break", { match: "queue?tenant=acme", times: 9 }) },
    workers: { path: "/workers", whole },
    "workers-platform": { path: "/workers", whole, before: platform },
    "workers-none": { path: "/workers", before: async () => (await platform(), fake("office", { set: { workers: [], hosts: [], pools: [] } })) },
    worker: { path: `/workers/${REMOTE_WORKER}`, whole, before: platform },
    "worker-reader": { path: `/workers/${DRAINING_WORKER}`, whole },
    "worker-outdated": { path: `/workers/${HIDDEN_WORKER}`, whole, before: platform },
    "worker-remove": { path: `/workers/${REMOTE_WORKER}`, before: platform, then: press("Remove") },
    "worker-add": { path: "/workers/add", whole, before: platform, then: (page) => page.getByText("Limits, priority and expiry").click() },
    "worker-add-command": { path: "/workers/add", whole, before: platform, then: command },
    "worker-add-small": {
      path: "/workers/add",
      whole,
      before: platform,
      then: async (page) => {
        await command(page);
        await page.getByText("Waiting for the machine.").waitFor();
        await fake("office", { enroll: "connected", tiny: true });
        await page.getByRole("heading", { name: /only for small jobs/ }).waitFor();
      },
    },
    "worker-add-connected": {
      path: "/workers/add",
      whole,
      before: platform,
      then: async (page) => {
        await command(page);
        await page.getByText("Waiting for the machine.").waitFor();
        await fake("office", { enroll: "connected" });
        await page.getByRole("heading", { name: /is ready/ }).waitFor();
      },
    },
    "worker-add-unready": { path: "/workers/add", before: async () => (await platform(), fake("office", { set: { setup: { ready: false, problems: [{ code: "address", message: "the worker link listens on this machine only: set listen to an address workers can reach, such as 0.0.0.0:7443" }] } } })) },
    history: { path: "/history", whole },
    "history-speed": { path: "/history?repo=acme/app", whole, before: past },
    "history-job": { path: "/history?repo=acme/app&job=test", whole, before: past },
    "history-failures": { path: "/history/failures?repo=acme/app", whole, before: past },
    "history-waits": { path: "/history/waits?repo=acme/app", whole, before: past },
    "history-compare": { path: `/history/compare?repo=acme/app&base=${attemptId(31)}&head=${FAILED_ATTEMPT}`, whole },
    "history-search": { path: "/history/search?repo=acme/app&q=panicked", whole },
    "history-flaky": { path: "/history/flaky?repo=acme/app", whole },
    organizations: { path: "/organizations", whole },
    "org-overview": org("", async () => (await admin(), fake("office", { set: {} }))),
    "org-reader": org("", async () => fake("office", {})),
    "org-members": org("/members"),
    "org-join": { path: "/organizations/acme", before: () => fake("office", { platform: true, outside: true }), then: press("Join acme") },
    "org-members-outside": org("/members", () => fake("office", { platform: true, outside: true })),
    "org-members-remove": { path: "/organizations/acme/members", before: admin, then: press("More about Rui Tavares") },
    "org-invitations": org("/invitations"),
    "org-invite": {
      path: "/organizations/acme/invitations",
      before: admin,
      then: async (page) => {
        await press("Invite")(page);
        await page.getByRole("dialog").waitFor();
      },
    },
    "org-repositories": org("/repositories"),
    "org-repository": { ...org(""), path: "/repositories/repo_app/settings" },
    "org-repository-errors": { ...org("", admin, press("Set access")), path: "/repositories/repo_app/settings" },
    "org-secrets": org("/secrets"),
    "org-secrets-repository": org("/secrets?repo=app"),
    "org-secrets-allow": { path: "/organizations/acme/secrets", before: admin, then: press("More about NPM_TOKEN") },
    "org-secrets-import": { path: "/organizations/acme/secrets?repo=app", before: admin, then: byHand },
    "org-secrets-import-open": {
      path: "/organizations/acme/secrets?repo=app",
      before: admin,
      then: async (page) => {
        await byHand(page);
        await page.getByLabel("Names", { exact: true }).fill("API_TOKEN, SENTRY_DSN");
        await press("Make the workflow")(page);
        await page.getByLabel("The workflow").waitFor();
      },
    },
    "org-secrets-import-came": {
      path: "/organizations/acme/secrets?repo=app",
      before: async () => {
        await admin();
        await fake("office", { set: { imports: { app: [importOf(Date.now())] } } });
      },
      then: async (page) => {
        await press("Import from GitHub Actions")(page);
        await page.getByLabel("The workflow").waitFor();
        const names = [
          { name: "API_TOKEN", result: "stored", message: "stored" },
          { name: "DEPLOY_KEY", result: "kept", message: "kept: the repository has one of this name" },
          { name: "SENTRY_DSN", result: "bad_value", message: "not stored: GitHub gave no value, or one that does not have 4 to 65,536 bytes" },
        ];
        await fake("office", { set: { imports: { app: [importOf(Date.now(), { state: "delivered", workflow: undefined, delivered: { at_ms: Date.now(), run: "16123456789", attempt: 1, names } })] } } });
        await page.getByText("1 of 3 secrets").waitFor();
      },
    },
    "org-secrets-delete-last": {
      path: "/organizations/acme/secrets",
      before: admin,
      then: async (page) => {
        await press("More about NPM_TOKEN")(page);
        await page.getByRole("menuitem", { name: "Delete" }).click();
        await press("Continue")(page);
        await page.getByLabel("Your password").waitFor();
      },
    },
    "org-storage-shorter": { path: "/organizations/acme/storage?edit=app", before: admin, then: shorter },
    "org-storage-shorter-last": {
      path: "/organizations/acme/storage?edit=app",
      before: admin,
      then: async (page) => {
        await shorter(page);
        await press("Continue")(page);
        await page.getByLabel("Your password").waitFor();
      },
    },
    "org-storage-waiting": {
      path: "/organizations/acme/storage?edit=app",
      before: admin,
      then: async (page) => {
        await shorter(page);
        await confirmed(page, "app", "Keep less");
        await page.getByRole("button", { name: "Call off" }).waitFor();
      },
    },
    "platform-suspend": {
      path: "/platform",
      before: platform,
      then: async (page) => {
        await press("More about northwind")(page);
        await page.getByRole("menuitem", { name: "Suspend" }).click();
      },
    },
    "org-secrets-approval": {
      path: "/organizations/acme/secrets?repo=app",
      before: admin,
      then: async (page) => {
        await press("More about DEPLOY_KEY")(page);
        await page.getByRole("menuitem", { name: "Require an approval" }).click();
        await page.getByRole("radio", { name: /who did not cause/ }).check();
      },
    },
    "org-service-accounts": org("/service-accounts"),
    "org-service-account": org(`/service-accounts/${BOT}`),
    "org-storage": org("/storage", platform),
    "org-storage-repository": org("/storage?edit=app"),
    "org-storage-clean": {
      path: "/organizations/acme/storage",
      before: admin,
      then: async (page) => {
        await press("Delete old logs or artifacts")(page);
        await page.getByText(/in \d+ runs/).waitFor();
      },
    },
    "org-storage-clean-last": {
      path: "/organizations/acme/storage",
      before: admin,
      then: async (page) => {
        await press("Delete old logs or artifacts")(page);
        await page.getByText(/in \d+ runs/).waitFor();
        await press("Continue")(page);
        await page.getByLabel("Your password").waitFor();
      },
    },
    "org-runner": org("/runner"),
    "org-runner-jobs": org("/runner?repo=app"),
    "org-repositories-add": org("/add-repositories"),
    "org-repositories-add-git": org("/add-repositories/git"),
    "org-repository-new": { ...org(""), path: "/repositories/repo_infra/settings" },
    "org-activity": org("/activity"),
    "org-broken": org("/members", async () => (await admin(), fake("break", { match: "/members", times: 9 }))),
    "step-up": {
      path: "/platform/registration",
      before: async () => (await platform(), fake("office", { proven: false })),
      then: async (page) => {
        await page.getByRole("radio", { name: /^Anybody may apply/ }).check();
        await press("Save policy")(page);
        await page.getByLabel("Your password").waitFor();
      },
    },
    platform: { path: "/platform", whole, before: platform },
    "platform-filling": { path: "/platform", whole, before: async () => (await platform(), fake("office", { full: 5 })) },
    "platform-applications": { path: "/platform/applications", whole, before: platform },
    "platform-registration": { path: "/platform/registration", whole, before: platform },
    "platform-pools": { path: "/platform/pools", whole, before: platform },
    "platform-storage": { path: "/platform/storage", whole, before: platform },
    "platform-backups-fewer": { path: "/platform/storage", before: platform, then: fewer },
    "platform-backups-sooner": {
      path: "/platform/storage",
      before: platform,
      then: async (page) => {
        await page.getByLabel("Make one every").fill("1");
        await press("Save schedule")(page);
        await page.getByText(/of 3 backups/).waitFor();
      },
    },
    "platform-backups-fewer-last": {
      path: "/platform/storage",
      before: platform,
      then: async (page) => {
        await fewer(page);
        await press("Continue")(page);
        await page.getByLabel("Your password").waitFor();
      },
    },
    "platform-storage-organization": { path: "/platform/storage?organization=acme", whole, before: platform },
    "platform-servers": { path: "/platform/servers", whole, before: platform },
    "platform-windows": { path: "/platform/windows", whole, before: platform },
    "platform-windows-key": { path: "/platform/windows", before: platform, then: press("Replace key") },
    "platform-updates": { path: "/platform/updates", whole, before: platform },
    "platform-updates-ask": { path: "/platform/updates", before: platform, then: press("Update now") },
    "platform-log": { path: "/platform/log", whole, before: platform },
    "platform-audit": { path: "/platform/audit", before: platform },
  };
}
