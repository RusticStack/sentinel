import assert from "node:assert/strict";
import { test } from "node:test";
import { signInName } from "../../src/lib/account-name.ts";

test("an account that chose no name signs in with its address, and not by what the controller made up", () => {
  assert.equal(signInName({ username: "dana", email: "dana@example.test" }), "dana");
  assert.equal(signInName({ username: "user-f61b79f11319", email: "root@example.test" }), "root@example.test");
  assert.equal(signInName({ username: "user-f61b79f11319", email: null }), "user-f61b79f11319");
  assert.equal(signInName({ username: null, email: null }), "");
});
