import assert from "node:assert/strict";
import { test } from "node:test";
import { expectedVersion, nameProblem, valueProblem } from "../../src/features/organization/secret-rules.ts";
import { slugProblem } from "../../src/features/organization/slug.ts";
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

test("a change names the version it replaces, and 0 for a name that is new or was deleted", () => {
  const secrets = office().secrets.app!;
  assert.equal(expectedVersion("DEPLOY_KEY", secrets), 2);
  assert.equal(expectedVersion("OLD_TOKEN", secrets), 0);
  assert.equal(expectedVersion("NEW", secrets), 0);
});
