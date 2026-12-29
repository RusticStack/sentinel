import assert from "node:assert/strict";
import { test } from "node:test";
import { goneWords } from "../../src/features/logs/gone.ts";

test("a log that is gone says when, and by whom unless its time was over", () => {
  const expired_ms = Date.UTC(2026, 1, 3);
  const by = (name: string | null, platform: boolean) => goneWords({ expired_ms, deleted_by: { name, platform } });
  assert.equal(goneWords({ expired_ms }), "Its storage time was over on 2026-02-03.");
  assert.equal(goneWords({ expired_ms, deleted_by: null }), "Its storage time was over on 2026-02-03.");
  assert.equal(by("Rui Tavares", false), "Rui Tavares deleted it on 2026-02-03.");
  assert.equal(by(null, true), "An administrator of the platform deleted it on 2026-02-03.");
  assert.equal(by(null, false), "Somebody who has left since deleted it on 2026-02-03.");
});
