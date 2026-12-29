import assert from "node:assert/strict";
import { test } from "node:test";
import { codeOf, githubWays, isWay, wayAt } from "../../src/lib/sign-in-way.ts";

const CODE = "4d".repeat(16);
const GENERAL = "/auth/github/start";
const OWN = `${GENERAL}?organization=${CODE}`;

test("a way is one of three things", () => {
  for (const way of ["password", "github", CODE]) assert.ok(isWay(way));
  for (const other of [undefined, "", "acme", CODE.toUpperCase(), `${CODE}0`, "github;x"]) assert.ok(!isWay(other));
  assert.equal(codeOf("github"), null);
  assert.equal(wayAt(GENERAL), "github");
  assert.equal(wayAt(OWN), CODE);
  assert.equal(wayAt(`${GENERAL}?organization=acme`), "github");
});

test("the way that was used last is offered first", () => {
  assert.deepEqual(githubWays(undefined, null, null), []);
  assert.deepEqual(githubWays("password", null, GENERAL), [{ href: GENERAL, last: false }]);
  assert.deepEqual(githubWays("github", null, GENERAL), [{ href: GENERAL, last: true }]);
  assert.deepEqual(githubWays(CODE, OWN, null), [{ href: OWN, last: true }]);
  assert.deepEqual(githubWays(CODE, OWN, GENERAL), [{ href: OWN, last: true }, { href: GENERAL, last: false }]);
  assert.deepEqual(githubWays(undefined, null, OWN), [{ href: OWN, last: false }]);
});

test("an address that was renewed since is not offered as the last one", () => {
  // The controller answers an unknown address as it does the general one.
  assert.deepEqual(githubWays(CODE, null, null), []);
  assert.deepEqual(githubWays(CODE, GENERAL, GENERAL), [{ href: GENERAL, last: false }]);
});
