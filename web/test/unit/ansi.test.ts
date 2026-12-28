import assert from "node:assert/strict";
import { test } from "node:test";
import { plain, settled, spans } from "../../src/features/logs/ansi.ts";

const E = "\x1b";

test("escapes are taken out of the text", () => {
  assert.equal(plain(`${E}[1;31merror${E}[0m: x`), "error: x");
  assert.equal(plain(`${E}]8;;https://x.test${E}\\link${E}]8;;\x07`), "link");
  assert.equal(plain(`a${E}[2K${E}[1Gb${E}(Bc`), "abc");
  assert.equal(plain("no escapes"), "no escapes");
});

test("colours become spans", () => {
  assert.deepEqual(spans(`a${E}[31mb${E}[1mc${E}[0md`), [
    { text: "a", look: "" },
    { text: "b", look: "text-ansi-red" },
    { text: "c", look: "text-ansi-red font-semibold" },
    { text: "d", look: "" },
  ]);
  assert.deepEqual(spans(`${E}[92mok${E}[39m.`), [
    { text: "ok", look: "text-ansi-green" },
    { text: ".", look: "" },
  ]);
});

test("the operands of extended colours are not codes", () => {
  assert.deepEqual(spans(`${E}[38;5;1mx`), [{ text: "x", look: "" }]);
  assert.deepEqual(spans(`${E}[38;2;31;32;33;1mx`), [{ text: "x", look: "font-semibold" }]);
});

test("a carriage return starts the line over", () => {
  assert.equal(settled("10%\r50%\r100%"), "100%");
  assert.equal(settled("windows\r"), "windows");
});
