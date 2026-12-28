import assert from "node:assert/strict";
import { test } from "node:test";
import type { Settings } from "../../src/api/administration.ts";
import { destinationProblem, domainProblem, joinOf, readRows, refusedField, STORAGE_ROWS, typedOf } from "../../src/features/platform/settings.ts";
import { GIB } from "../../src/lib/amounts.ts";

const defaults: Settings["defaults"] = {
  placement_order: "fastest",
  source_destinations: [],
  auto_join: [],
  runners: { classes: [], group_id: 1 },
  backup: { interval_secs: 3000, keep: 24 },
  storage: { quota_bytes: 0, tenant_quota_bytes: null, personal_quota_bytes: null, soft_percent: 80, hard_percent: 100, log_retention_secs: 14 * 86_400, artifact_retention_secs: 90 * 86_400, run_artifact_bytes: 16 * GIB },
};
const of = (storage: Partial<Settings["defaults"]["storage"]> = {}): Settings => ({ settings: { ...defaults, storage: { ...defaults.storage, ...storage } }, defaults, sized: { tenant_quota_bytes: 50 * GIB, personal_quota_bytes: 10 * GIB } });
const typed = (settings: Settings) => Object.fromEntries(STORAGE_ROWS.map((row) => [row.key, typedOf(row, settings)]));

test("what nobody touched is not sent", () => {
  const settings = of({ tenant_quota_bytes: 100 * GIB, log_retention_secs: 1234 });
  assert.deepEqual(readRows(STORAGE_ROWS, typed(settings), settings), { patch: null, problems: {}, deletes: [] });
});

test("an emptied field goes back to the default, and no limit is not the default", () => {
  const settings = of({ log_retention_secs: 7 * 86_400, tenant_quota_bytes: 100 * GIB });
  const all = typed(settings);
  all["storage.log_retention_secs"]!.text = "";
  all["storage.tenant_quota_bytes"] = { choice: "none", text: "" };
  assert.deepEqual(readRows(STORAGE_ROWS, all, settings).patch, { storage: { log_retention_secs: null, tenant_quota_bytes: 0 } });
  all["storage.tenant_quota_bytes"] = { choice: "sized", text: "" };
  assert.deepEqual(readRows(STORAGE_ROWS, all, settings).patch, { storage: { log_retention_secs: null, tenant_quota_bytes: null } });
});

test("a shorter time says what it deletes, a longer one does not", () => {
  const settings = of();
  const all = typed(settings);
  all["storage.log_retention_secs"]!.text = "3";
  all["storage.artifact_retention_secs"]!.text = "120";
  assert.deepEqual(readRows(STORAGE_ROWS, all, settings).deletes, [{ what: "Logs", ms: 3 * 86_400_000 }]);
});

test("a chosen limit needs an amount, and the warning comes before the refusal", () => {
  const settings = of();
  const all = typed(settings);
  all["storage.quota_bytes"] = { choice: "own", text: "" };
  all["storage.hard_percent"]!.text = "70";
  assert.deepEqual(Object.keys(readRows(STORAGE_ROWS, all, settings).problems).sort(), ["storage.quota_bytes", "storage.soft_percent"]);
});

test("a refusal finds its field", () => {
  assert.equal(refusedField("invalid storage.soft_percent: it must not be above hard_percent"), "storage.soft_percent");
  assert.equal(refusedField("domain listed earlier"), null);
});

test("a Git server is an origin, without a path", () => {
  for (const good of ["https://git.example.com", "https://git.example.com:8443", "ssh://git@git.example.com", "ssh://git@git.example.com:2222"]) assert.equal(destinationProblem(good), null, good);
  for (const bad of ["", "http://git.example.com", "https://git.example.com/team", "https://git.example.com/", "https://user@git.example.com", "ssh://git.example.com", "ssh://git@git.example.com/team/app"]) assert.ok(destinationProblem(bad), bad);
});

test("a domain without an organization has one named after it", () => {
  assert.deepEqual(joinOf("partner.example"), { domain: "partner.example", organization: "partner-example", derived: true });
  assert.deepEqual(joinOf("example.test=acme"), { domain: "example.test", organization: "acme", derived: false });
  assert.equal(domainProblem("example.com"), null);
  assert.ok(domainProblem("@example.com"));
});
