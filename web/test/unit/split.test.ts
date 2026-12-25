/** The tests' front, nginx and Caddy must send the same paths to the controller, or the tests prove nothing about a deployment. */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { CONTROLLER } from "../fake/front.ts";

const example = (name: string) => readFileSync(path.join(import.meta.dirname, "../../../examples", name), "utf8");

function nginx(address: string): boolean {
  const conf = example("sentinel.nginx.conf");
  const at = address.split("?")[0]!;
  for (const [, exact, name, upstream] of conf.matchAll(/location (=|~) (\S+) \{\s*proxy_pass http:\/\/(\w+);/g)) {
    if (exact === "=" ? at === name : new RegExp(name!).test(at)) return upstream === "sentinel_controller";
  }
  return false;
}

function caddy(address: string): boolean {
  const patterns = example("Caddyfile").match(/@controller path (.+)/)![1]!.split(" ");
  const at = address.split("?")[0]!;
  return patterns.some((pattern) => (pattern.endsWith("*") ? at.startsWith(pattern.slice(0, -1)) : at === pattern));
}

test("nginx, Caddy and the tests split the origin alike", () => {
  const controller = ["/api/v1/me", "/api/v1/runs/x/wait?since=1", "/oauth/token", "/auth/github/start", "/.well-known/oauth-authorization-server", "/dl/abc", "/mcp", "/device", "/device?code=1"];
  const web = ["/", "/login?next=/api/v1/me", "/runs/run_1", "/aggregate/run/run_1", "/_next/static/x.js", "/healthz", "/metrics", "/apiary", "/devices", "/mcp/x", "/api/v2/x"];
  for (const [addresses, expected] of [[controller, true], [web, false]] as const) {
    for (const address of addresses) {
      assert.equal(CONTROLLER.test(address), expected, `the tests' front: ${address}`);
      assert.equal(nginx(address), expected, `nginx: ${address}`);
      assert.equal(caddy(address), expected, `Caddy: ${address}`);
    }
  }
});
