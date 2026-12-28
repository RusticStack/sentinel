/** Measures the colour tokens the interface puts on each other, in both themes. */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";

const css = readFileSync(path.join(import.meta.dirname, "../../src/app/globals.css"), "utf8");
const COLOUR = "oklch\\(([\\d.]+) ([\\d.]+) ([\\d.]+)\\)";
const tokens = new Map([...css.matchAll(new RegExp(`--([a-z-]+): light-dark\\(${COLOUR}, ${COLOUR}\\)`, "g"))].map(([, name, ...values]) => [name!, [values.slice(0, 3).map(Number), values.slice(3, 6).map(Number)]]));

/** Of an OKLCH colour, cut to what sRGB can show. */
function luminance([lightness, chroma, hue]: number[]): number {
  const [a, b] = [chroma! * Math.cos((hue! * Math.PI) / 180), chroma! * Math.sin((hue! * Math.PI) / 180)];
  const l = (lightness! + 0.3963377774 * a + 0.2158037573 * b) ** 3;
  const m = (lightness! - 0.1055613458 * a - 0.0638541728 * b) ** 3;
  const s = (lightness! - 0.0894841775 * a - 1.291485548 * b) ** 3;
  const [red, green, blue] = [4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s, -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s, -0.0041960863 * l - 0.7034186147 * m + 1.707614701 * s].map((channel) => Math.min(1, Math.max(0, channel)));
  return 0.2126 * red! + 0.7152 * green! + 0.0722 * blue!;
}

function contrast(front: string, back: string, theme: number): number {
  const [low, high] = [front, back].map((name) => luminance(tokens.get(name)?.[theme] ?? assert.fail(`no token --${name}`))).sort((x, y) => x - y);
  return (high! + 0.05) / (low! + 0.05);
}

const PANELS = ["frame", "background", "well", "card", "accent"];
const TINTS = ["fail-tint", "live-tint", "warn-tint", "pass-tint"];
const PAIRS: Record<string, { on: string[]; least: number }> = {
  foreground: { on: [...PANELS, "popover", "muted", "secondary", ...TINTS], least: 4.5 },
  "muted-foreground": { on: [...PANELS, "popover", "muted", "secondary", ...TINTS], least: 4.5 },
  "faint-foreground": { on: [...PANELS, "muted"], least: 4.5 },
  live: { on: [...PANELS, "live-tint"], least: 4.5 },
  pass: { on: [...PANELS, "pass-tint"], least: 4.5 },
  fail: { on: [...PANELS, "fail-tint"], least: 4.5 },
  warn: { on: [...PANELS, "warn-tint", "fail-tint"], least: 4.5 },
  "primary-foreground": { on: ["primary"], least: 4.5 },
  "on-fail": { on: ["fail"], least: 4.5 },
  ...Object.fromEntries(["log", "ansi-red", "ansi-green", "ansi-yellow", "ansi-blue", "ansi-magenta", "ansi-cyan"].map((name) => [name, { on: ["well"], least: 4.5 }])),
  // What is seen and not read.
  trace: { on: ["background"], least: 3 },
  input: { on: ["background", "card"], least: 3 },
  ring: { on: ["frame", "background", "card"], least: 3 },
};

for (const [theme, name] of ["light", "dark"].entries()) {
  test(`contrast in the ${name} theme`, () => {
    const short = Object.entries(PAIRS).flatMap(([front, { on, least }]) =>
      on.flatMap((back) => {
        const value = contrast(front, back, theme);
        return value < least ? [`${front} on ${back}: ${value.toFixed(2)}, needs ${least}`] : [];
      }),
    );
    assert.deepEqual(short, []);
  });
}
