import assert from "node:assert/strict";
import { test } from "node:test";
import { EMPTY, packDraft, unpackDraft } from "../../src/features/setup/draft.ts";
import { emailProblem, originProblem, slugProblem } from "../../src/lib/fields.ts";
import { tooMany } from "../../src/lib/format.ts";
import { githubReturn, isGithubUrl, signInStart } from "../../src/lib/github-app.ts";
import { fragmentToken, packInvitation, unpackInvitation } from "../../src/lib/one-time.ts";
import { passwordAdvice, passwordProblem } from "../../src/lib/password.ts";

const HEX = "0a".repeat(32);

test("a one-time token is taken from the fragment only when it is one and alone", () => {
  assert.equal(fragmentToken(`#token=${HEX}`, "verification"), HEX);
  assert.equal(fragmentToken(`#token=sntl_${HEX}`, "invitation"), `sntl_${HEX}`);
  assert.equal(fragmentToken(`#token=sntl_${HEX}`, "verification"), null);
  for (const bad of ["", "#", "#token=", `#token=${HEX}0`, `#token=${HEX}&token=${HEX}`, `?token=${HEX}`, `#token=${HEX}&x=${"y".repeat(600)}`]) {
    assert.equal(fragmentToken(bad, "verification"), null, bad);
  }
});

test("a waiting invitation ends after ten minutes and is never something else", () => {
  const token = `sntl_${HEX}`;
  const raw = packInvitation(token, 1000);
  assert.equal(unpackInvitation(raw, 1001), token);
  assert.equal(unpackInvitation(raw, 1000 + 600_000), null);
  assert.equal(unpackInvitation(raw, 0), null, "stored in the future");
  for (const bad of [null, "", "{", "null", "[]", JSON.stringify({ token: HEX, until: 2000 }), JSON.stringify({ token, until: "soon" })]) assert.equal(unpackInvitation(bad, 1500), null, String(bad));
});

test("the setup draft stores only its own answers and believes only possible ones", () => {
  const raw = packDraft({ ...EMPTY, email: "a@b.test", token: HEX, password: "secret words" } as typeof EMPTY, 3);
  assert.ok(!raw.includes(HEX) && !raw.includes("secret words"));
  assert.deepEqual(unpackDraft(raw, 5), { answers: { ...EMPTY, email: "a@b.test" }, step: 3 });
  assert.deepEqual(unpackDraft(JSON.stringify({ step: 99, registration: "open", email: 7, extra: "x" }), 5), { answers: EMPTY, step: 5 });
  for (const bad of [null, "", "{", "null", "7"]) assert.deepEqual(unpackDraft(bad, 5), { answers: EMPTY, step: 0 }, String(bad));
});

test("a password is measured in bytes, and advice never refuses what the controller takes", () => {
  assert.match(passwordProblem("elevenchars")!, /at least 12/);
  assert.equal(passwordProblem("twelve chars"), null);
  assert.equal(passwordProblem("ééééééé"), null, "14 bytes in 7 characters");
  assert.match(passwordProblem("é".repeat(129))!, /at most/);
  assert.match(passwordProblem(" ".repeat(20))!, /spaces/);
  assert.equal(passwordAdvice("aaaaaaaaaaaaaaaaaaaaaaa").strength, 1);
  assert.equal(passwordAdvice("password12345678").strength, 1);
  assert.match(passwordAdvice("robin and the seven hills", ["robin@example.test"]).hint, /your own name/);
  assert.equal(passwordAdvice("Twelve unrelated otters, 1 pond").strength, 4);
});

test("fields say what to change", () => {
  assert.equal(emailProblem(" name@example.com "), null);
  for (const bad of ["", "name", "name@host", "a b@c.d"]) assert.ok(emailProblem(bad), bad);
  assert.equal(slugProblem("acme-1"), null);
  for (const bad of ["a", "Acme", "-acme", "acme-", "a_b", "x".repeat(64)]) assert.ok(slugProblem(bad), bad);
  assert.equal(originProblem("https://ci.example.com"), null);
  for (const bad of ["ci.example.com", "ftp://x.test", "https://a:b@x.test", "https://x.test/?a", "https://x.test/#a"]) assert.ok(originProblem(bad), bad);
  assert.equal(tooMany({ retry_after_ms: 900 }), "Too many attempts. Try again in 1 second.");
  assert.equal(tooMany({ retry_after_ms: 900_000 }), "Too many attempts. Try again in 15 minutes.");
  assert.equal(tooMany({ retry_after_ms: 900_000 }, "invitations in an hour"), "Too many invitations in an hour. Try again in 15 minutes.");
});

test("only what GitHub sends goes on from its return, and only GitHub is gone to", () => {
  const state = "s".repeat(43);
  assert.deepEqual(githubReturn("/setup/github/created", new URLSearchParams({ code: "abc", state, next: "//evil.test" })), { code: "abc", state });
  assert.deepEqual(githubReturn("/setup/github/installed", new URLSearchParams({ installation_id: "1e9", setup_action: "delete", state: '"><b' })), {});
  assert.deepEqual(githubReturn("/runs", new URLSearchParams({ code: "abc" })), {});
  assert.ok(isGithubUrl("https://github.com/apps/x/installations/new?state=1"));
  for (const bad of ["http://github.com/", "javascript:alert(1)", "https://user:pass@github.com/", "/apps/x", ""]) assert.ok(!isGithubUrl(bad), bad);
});

test("the way to GitHub is the controller's own, which it names with its public address", () => {
  const code = "5e".repeat(16);
  assert.equal(signInStart(`https://ci.example.test/auth/github/start?organization=${code}`), `/auth/github/start?organization=${code}`);
  assert.equal(signInStart("https://ci.example.test/auth/github/start"), "/auth/github/start");
  assert.equal(signInStart("/auth/github/start"), "/auth/github/start");
  for (const bad of [null, undefined, "", "javascript:/auth/github/start", "https://ci.example.test/elsewhere", "//evil.test/x", "https://ci.example.test/auth/github/start#x", "https://evil.test/?/auth/github/start"]) assert.equal(signInStart(bad), null, String(bad));
});
