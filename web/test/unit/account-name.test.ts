import assert from "node:assert/strict";
import { test } from "node:test";
import { accountName } from "../../src/lib/account-name.ts";

test("an account that was given no name goes by its address, and not by what the controller made up", () => {
  assert.equal(accountName({ username: "dana", email: "dana@example.test" }), "dana");
  assert.equal(accountName({ username: "user-f61b79f11319", email: "root@example.test" }), "root@example.test");
  assert.equal(accountName({ username: "user-f61b79f11319", email: null }), "user-f61b79f11319");
  assert.equal(accountName({ username: null, email: null }), "Account");
});
