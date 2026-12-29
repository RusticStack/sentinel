import assert from "node:assert/strict";
import { test } from "node:test";
import { pathProblem, refsOf, refsSentence, refsText, remoteOf, writersOf, writersText } from "../../src/features/organization/source-words.ts";

test("an address is read as it is given to git clone", () => {
  assert.deepEqual(remoteOf(" git@git.example.com:team/app.git "), { address: "ssh://git@git.example.com/team/app.git", transport: "ssh", host: "git.example.com", port: null, name: "app" });
  assert.deepEqual(remoteOf("https://git.example.com:8443/team/my app"), null);
  assert.equal(remoteOf("https://git.example.com:8443/team/app/")?.name, "app");
  assert.equal(remoteOf("ssh://git@git.example.com:2222/app.git")?.port, "2222");
  // A token in an address would be stored and shown with it.
  for (const address of ["", "app", "http://git.example.com/app", "https://token@git.example.com/app", "https://a:b@git.example.com/app", "ssh://git.example.com/app", "git@git.example.com:"]) assert.equal(remoteOf(address), null, address);
});

test("branches and tags are written as people name them", () => {
  assert.deepEqual(refsOf("main, release/* tags/v*"), ["refs/heads/main", "refs/heads/release/*", "refs/tags/v*"]);
  assert.deepEqual(refsOf(" "), []);
  for (const text of ["*/main", "a..b", "a//b", "/main", "a~1"]) assert.equal(refsOf(text), null, text);
  for (const refs of [["refs/heads/main", "refs/tags/v*"], ["refs/heads/*"]]) assert.deepEqual(refsOf(refsText(refs)), refs);
  assert.equal(refsText(["refs/heads/*", "refs/tags/*"]), "");
  assert.equal(refsSentence(["refs/heads/*", "refs/tags/*"]), "Every branch and tag");
  assert.equal(refsSentence(["refs/heads/main", "refs/tags/v*"]), "main, tag v*");
});

test("where jobs may write is the default, nowhere, or the names a person gives", () => {
  assert.equal(writersText({ refs: ["refs/heads/main", "refs/tags/*"], chosen: false }), "");
  assert.equal(writersOf(""), null);
  for (const refs of [[], ["refs/heads/main", "refs/tags/v*"]]) assert.deepEqual(writersOf(writersText({ refs, chosen: true })), refs);
  assert.equal(writersOf("a..b"), undefined);
});

test("a pipeline file is inside the repository", () => {
  assert.equal(pathProblem("ci/build.yml"), undefined);
  for (const path of ["", "/etc/passwd", "../ci.yml", "a/../../b"]) assert.notEqual(pathProblem(path), undefined, path);
});
