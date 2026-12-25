/** Measures the pairs of colour tokens the interface puts on each other, in both themes. */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";

const css = readFileSync(path.join(import.meta.dirname, "../../src/app/globals.css"), "utf8");
const tokens = new Map([...css.matchAll(/--color-([a-z-]+): light-dark\((#[0-9a-f]{6}), (#[0-9a-f]{6})\)/g)].map(([, name, light, dark]) => [name!, [light!, dark!]]));

function luminance(hex: string): number {
  const [r, g, b] = [1, 3, 5].map((i) => {
    const channel = Number.parseInt(hex.slice(i, i + 2), 16) / 255;
    return channel <= 0.04045 ? channel / 12.92 : ((channel + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r! + 0.7152 * g! + 0.0722 * b!;
}

function contrast(a: string, b: string): number {
  const [low, high] = [luminance(a), luminance(b)].sort((x, y) => x - y);
  return (high! + 0.05) / (low! + 0.05);
}

const TONES = ["pass", "fail", "busy", "warn", "idle"];
const PAIRS: [front: string, back: string, least: number][] = [
  ...["ground", "surface", "raised"].flatMap((back): [string, string, number][] => [
    ["ink", back, 7],
    ["quiet", back, 4.5],
  ]),
  ["on-ink", "ink", 7],
  ...TONES.flatMap((tone): [string, string, number][] => [
    [tone, "ground", 4.5],
    [tone, "surface", 4.5],
    [tone, "raised", 3],
  ]),
  ["ink", "fail-wash", 7],
  ["ink", "warn-wash", 7],
  ["fail", "fail-wash", 4.5],
  // The outline of controls.
  ["edge", "ground", 3],
  ["edge", "surface", 3],
];

for (const [at, theme] of ["light", "dark"].entries()) {
  test(`contrast in the ${theme} theme`, () => {
    const short = PAIRS.flatMap(([front, back, least]) => {
      const value = contrast(tokens.get(front)![at]!, tokens.get(back)![at]!);
      return value < least ? [`${front} on ${back}: ${value.toFixed(2)}, needs ${least}`] : [];
    });
    assert.deepEqual(short, []);
  });
}
