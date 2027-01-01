import assert from "node:assert/strict";
import { test } from "node:test";
import type { Settings } from "../../src/api/administration.ts";
import { BACKUP_ROWS, destinationProblem, domainProblem, inWords, joinOf, overNumber, readRows, refusedField, rowOf, STORAGE_ROWS, typedOf } from "../../src/features/platform/settings.ts";
import { GIB } from "../../src/lib/amounts.ts";

const defaults: Settings["defaults"] = {
  placement_order: "fastest",
  updates: { mode: "tell", from_hour: 2, to_hour: 5 },
  source_destinations: [],
  auto_join: [],
  runners: { classes: [], group_id: 1 },
  backup: { interval_secs: 3000, keep: 24 },
  storage: { quota_bytes: 0, tenant_quota_bytes: null, personal_quota_bytes: null, soft_percent: 80, hard_percent: 100, log_retention_secs: 14 * 86_400, artifact_retention_secs: 90 * 86_400, run_artifact_bytes: 16 * GIB, source_fetch_bytes: 2 ** 29 },
};
const of = (storage: Partial<Settings["defaults"]["storage"]> = {}): Settings => ({ waiting: [], settings: { ...defaults, storage: { ...defaults.storage, ...storage } }, defaults, sized: { tenant_quota_bytes: 50 * GIB, personal_quota_bytes: 10 * GIB } });
const typed = (settings: Settings) => Object.fromEntries(STORAGE_ROWS.map((row) => [row.key, typedOf(row, settings)]));

test("what nobody touched is not sent", () => {
  const settings = of({ tenant_quota_bytes: 100 * GIB, log_retention_secs: 1234 });
  assert.deepEqual(readRows(STORAGE_ROWS, typed(settings), settings), { patch: null, problems: {}, deletes: [], fewer: null });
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
  assert.deepEqual(readRows(STORAGE_ROWS, all, settings).deletes, [{ kind: "logs", ms: 3 * 86_400_000 }]);
});

test("fewer backups, or as many that reach back less far, delete the oldest sooner", () => {
  const settings = of();
  const asks = (minutes: string, keep: string) => readRows(BACKUP_ROWS, { "backup.interval_secs": { choice: "own", text: minutes }, "backup.keep": { choice: "own", text: keep } }, settings).fewer;
  assert.deepEqual(asks("", "3"), { interval_secs: 3000, keep: 3 });
  assert.deepEqual(asks("5", "30"), { interval_secs: 300, keep: 30 }, "more of them, but over a shorter time");
  assert.deepEqual(asks("500", "12"), { interval_secs: 30_000, keep: 12 }, "the next one still deletes twelve");
  assert.deepEqual([asks("", ""), asks("", "30"), asks("60", ""), asks("25", "48")], [null, null, null, null]);
  assert.deepEqual(overNumber(["d", "c", "b", "a"], 3), ["b", "a"]);
  assert.deepEqual(overNumber(["b", "a"], 3), []);
});

test("a chosen limit needs an amount, and the warning comes before the refusal", () => {
  const settings = of();
  const all = typed(settings);
  all["storage.quota_bytes"] = { choice: "own", text: "" };
  all["storage.hard_percent"]!.text = "70";
  assert.deepEqual(Object.keys(readRows(STORAGE_ROWS, all, settings).problems).sort(), ["storage.quota_bytes", "storage.soft_percent"]);
});

test("whole hours are shown as hours, and what applies without a value says its unit", () => {
  const settings: Settings = { ...of(), settings: { ...defaults, backup: { interval_secs: 21_600, keep: 24 } } };
  const row = rowOf(BACKUP_ROWS[0]!, settings);
  assert.deepEqual([row.after, typedOf(row, settings).text], ["h", "6"]);
  assert.equal(inWords(row, defaults.backup.interval_secs), "50 min");
  const read = (text: string) => readRows([row], { [row.key]: { choice: "own", text } }, settings);
  assert.deepEqual(read("0.5").patch, { backup: { interval_secs: 1800 } });
  assert.equal(read("0.01").problems[row.key], "The least is 5 min.");
  assert.equal(rowOf(BACKUP_ROWS[0]!, of()).after, "min");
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
