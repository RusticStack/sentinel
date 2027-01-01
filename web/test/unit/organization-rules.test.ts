import assert from "node:assert/strict";
import { test } from "node:test";
import { expectedVersion, importedNames, nameProblem, valueProblem } from "../../src/features/organization/secret-rules.ts";
import { slugProblem } from "../../src/lib/fields.ts";
import { office } from "../fake/office.ts";

test("names of organizations", () => {
  for (const slug of ["ab", "my-team", "a1"]) assert.equal(slugProblem(slug), null, slug);
  for (const slug of ["", "a", "My-team", "-team", "team-", "my_team"]) assert.notEqual(slugProblem(slug), null, slug);
});

test("names and values of secrets", () => {
  assert.equal(nameProblem("DEPLOY_TOKEN"), null);
  for (const name of ["", "deploy", "1TOKEN", "A-B", "A".repeat(65)]) assert.notEqual(nameProblem(name), null, name);
  assert.equal(valueProblem("four"), null);
  assert.notEqual(valueProblem("abc"), null);
  assert.equal(valueProblem("x".repeat(65_536)), null);
  assert.notEqual(valueProblem("é".repeat(32_769)), null);
});

test("names for an import are read as GitHub keeps them", () => {
  assert.deepEqual(importedNames(" api_token, NPM_TOKEN\nAPI_TOKEN,"), { names: ["API_TOKEN", "NPM_TOKEN"], wrong: null });
  assert.match(importedNames(" ").wrong!, /^Enter the names/);
  assert.match(importedNames("github_token").wrong!, /^GITHUB_TOKEN is GitHub's own/);
  assert.match(importedNames("A, B-C").wrong!, /^B-C /);
  assert.notEqual(importedNames(Array.from({ length: 201 }, (_, n) => `S${n}`).join()).wrong, null);
});

test("a change names the version it replaces, and 0 for a name that is new or was deleted", () => {
  const secrets = office().secrets.app!;
  assert.equal(expectedVersion("DEPLOY_KEY", secrets), 2);
  assert.equal(expectedVersion("OLD_TOKEN", secrets), 0);
  assert.equal(expectedVersion("NEW", secrets), 0);
});
