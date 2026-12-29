import assert from "node:assert/strict";
import { test } from "node:test";
import { undeliveredBecause } from "../../src/features/organization/source-words.ts";
import { troubleOf } from "../../src/features/runs/trouble.ts";

test("a secret that a job does not get is named, with who can change it", () => {
  assert.equal(troubleOf("secret DEPLOY_TOKEN: not set for this job")?.title, "The secret DEPLOY_TOKEN is not set for this job");
  const kept = troubleOf("secret DEPLOY_TOKEN: given only to a job that was approved, and this one has no `approval`");
  assert.deepEqual([kept?.title, kept?.remedy], ["This job does not get the secret DEPLOY_TOKEN", "It is given only to a job that was approved, and this one has no approval."]);
  assert.equal(troubleOf("secret DEPLOY_TOKEN: revoked")?.title, "The secret DEPLOY_TOKEN was revoked");
  assert.deepEqual([troubleOf("secret TOKEN: shorter than 4 bytes")?.detail, troubleOf("secret TOKEN: shorter than 4 bytes")?.secrets], ["shorter than 4 bytes", true]);
  // Nobody sets anything for this one.
  assert.equal(troubleOf("secret TOKEN: withheld from a run whose pipeline was sent along with it; start the run without one")?.secrets, false);
});

test("an image that cannot be had says whether its name or a login is missing", () => {
  // As Podman writes the answers of Docker Hub.
  const missing = troubleOf("preparation: image pull: Error: initializing source docker://busybox@sha256:a1: reading manifest sha256:a1 in docker.io/library/busybox: manifest unknown");
  assert.match(missing!.title, /does not have this image/);
  const secret = troubleOf("image pull: Error: initializing source docker://acme/app@sha256:a1: reading manifest sha256:a1 in docker.io/acme/app: errors: denied: requested access to the resource is denied unauthorized: authentication required");
  assert.match(secret!.remedy, /registry_auth/);
  assert.match(troubleOf("image pull: toomanyrequests: You have reached your pull rate limit")!.title, /limits how often/);
  assert.match(troubleOf("image pull: registry.example sent nothing for 60 seconds")!.title, /could not get/);
  assert.equal(troubleOf("the VM ended during boot"), null);
  assert.equal(troubleOf(null), null);
});

test("GitHub's words about a webhook that did not arrive lead to what is in the way", () => {
  // From "Troubleshooting webhooks" in GitHub's documentation.
  assert.match(undeliveredBecause("failed to connect to host", 502), /port 443/);
  assert.match(undeliveredBecause("timed out", 504), /firewall/);
  assert.match(undeliveredBecause("Peer certificate cannot be authenticated with given CA certificates", null), /certificate/);
  assert.match(undeliveredBecause("Invalid HTTP Response: 403", 403), /turns GitHub away/);
  assert.match(undeliveredBecause(null, null), /has to answer/);
});
