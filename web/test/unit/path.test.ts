import assert from "node:assert/strict";
import { test } from "node:test";
import { loginPath, returnCookie, sameOriginPath } from "../../src/lib/path.ts";
import { clientAddress } from "../../src/server/address.ts";
import { feedPath, parseFeedQuery } from "../../src/features/feed/query.ts";

test("only a path on this origin is a place to return to", () => {
  assert.equal(sameOriginPath("/runs/run_1?x=1"), "/runs/run_1?x=1");
  for (const bad of ["//evil.test", "/\\evil.test", "https://evil.test", "javascript:alert(1)", "/a\nb", "", null, undefined, ["/a"], `/${"a".repeat(3000)}`]) {
    assert.equal(sameOriginPath(bad), "/", String(bad));
  }
  assert.equal(loginPath("/"), "/login");
  assert.equal(loginPath("/runs/a?b=c&d=e"), "/login?next=%2Fruns%2Fa%3Fb%3Dc%26d%3De");
  assert.match(returnCookie("//evil.test", true), /^sentinel-return=%2F; .*Secure$/);
  assert.match(returnCookie(null, false), /Max-Age=0/);
});

test("the client address is the last entry of the one trusted header", () => {
  const headers = new Headers({ "x-forwarded-for": "10.0.0.1, 203.0.113.9", "x-real-ip": "198.51.100.1" });
  assert.equal(clientAddress(headers, ""), null);
  assert.equal(clientAddress(headers, "x-forwarded-for"), "203.0.113.9");
  assert.equal(clientAddress(new Headers({ "x-forwarded-for": "1.1.1.1, nonsense" }), "x-forwarded-for"), null);
  assert.equal(clientAddress(new Headers({ "x-forwarded-for": "[2001:db8::1]" }), "x-forwarded-for"), "2001:db8::1");
  assert.equal(clientAddress(new Headers(), "x-forwarded-for"), null);
});

test("the feed explains a search it cannot make", () => {
  assert.deepEqual(parseFeedQuery({ repo: "acme/app", by: "pr", q: "#12", state: "failed" }), { repo: "acme/app", by: "pr", q: "12" });
  assert.match(parseFeedQuery({ by: "sha", q: "0123456" }).problem!, /repository/);
  assert.match(parseFeedQuery({ repo: "acme/app", by: "pr", q: "x" }).problem!, /number/);
  assert.match(parseFeedQuery({ repo: "acme/app", by: "sha", q: "abc" }).problem!, /7/);
  assert.equal(parseFeedQuery({ repo: "../../etc" }).repo, undefined);
  assert.equal(parseFeedQuery({ repo: ["a/b", "c/d"] }).repo, undefined);
  assert.equal(parseFeedQuery({ after: "../../me" }).after, undefined);
  assert.equal(parseFeedQuery({ state: "green" }).state, undefined);
});

test("a feed query is answered by the list that knows it", () => {
  const ask = (raw: Record<string, string>) => feedPath(parseFeedQuery(raw));
  assert.equal(ask({}), "/api/v1/runs?limit=50");
  assert.equal(ask({ q: "main", state: "failed", after: "17.run_1" }), "/api/v1/runs?limit=50&after=17.run_1&state=failed&branch=main");
  assert.equal(ask({ repo: "acme/app", q: "a&b" }), "/api/v1/runs?limit=50&repository=acme%2Fapp&branch=a%26b");
  assert.equal(ask({ repo: "acme/app", by: "pr", q: "12", after: "17.run_1" }), "/api/v1/tenants/acme/repos/app/runs?limit=50&after=17.run_1&pr=12");
  // A search that cannot be made leaves the rest of the question standing.
  assert.equal(ask({ repo: "acme/app", by: "pr", q: "x" }), "/api/v1/runs?limit=50&repository=acme%2Fapp");
});
