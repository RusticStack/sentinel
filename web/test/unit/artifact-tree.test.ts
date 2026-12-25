import assert from "node:assert/strict";
import { test } from "node:test";
import type { ArtifactFile } from "../../src/api/types.ts";
import { folderTree, matching } from "../../src/features/runs/artifact-tree.ts";

const file = (path: string): ArtifactFile => ({ path, digest: "", len: 1, mode: 0o644, preview: null });

test("paths become folders, once each and in order", () => {
  const tree = folderTree(["b/z.txt", "a.txt", "b/c/d.txt", "b/a.txt", "a/x"].map(file));
  assert.deepEqual(tree.folders.map(({ path }) => path), ["a", "b"]);
  assert.deepEqual(tree.files.map(({ path }) => path), ["a.txt"]);
  const b = tree.folders[1]!;
  assert.deepEqual(b.files.map(({ path }) => path), ["b/a.txt", "b/z.txt"]);
  assert.deepEqual(b.folders.map(({ name, path }) => [name, path]), [["c", "b/c"]]);
});

test("the search looks at whole paths, whatever their case", () => {
  const files = ["Reports/unit.XML", "logs/build.txt"].map(file);
  assert.deepEqual(matching(files, " report").map(({ path }) => path), ["Reports/unit.XML"]);
  assert.equal(matching(files, "").length, 2);
});
