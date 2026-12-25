import localFont from "next/font/local";

/* `scripts/fonts.py` makes the files. The extended ranges have no fallback of their own, so that the font after them in
   the stack answers for every other character. Next reads these calls without running them: only literals may stand here. */
const inter = localFont({ src: "../fonts/inter-latin.woff2", weight: "400 600", variable: "--font-inter", display: "swap" });
const interExt = localFont({
  src: "../fonts/inter-latin-ext.woff2",
  weight: "400 600",
  variable: "--font-inter-ext",
  display: "swap",
  preload: false,
  adjustFontFallback: false,
  declarations: [{ prop: "unicode-range", value: "U+0100-02BA, U+02BD-02C5, U+02C7-02CC, U+02CE-02D7, U+02DD-02FF, U+0304, U+0308, U+0329, U+1D00-1DBF, U+1E00-1E9F, U+1EF2-1EFF, U+2020, U+20A0-20AB, U+20AD-20C0, U+2113, U+2C60-2C7F, U+A720-A7FF" }],
});
const mono = localFont({ src: "../fonts/geist-mono-latin.woff2", weight: "100 900", variable: "--font-geist-mono", display: "swap", preload: false, adjustFontFallback: false });
const monoExt = localFont({
  src: "../fonts/geist-mono-latin-ext.woff2",
  weight: "100 900",
  variable: "--font-geist-mono-ext",
  display: "swap",
  preload: false,
  adjustFontFallback: false,
  declarations: [{ prop: "unicode-range", value: "U+0100-02BA, U+02BD-02C5, U+02C7-02CC, U+02CE-02D7, U+02DD-02FF, U+0304, U+0308, U+0329, U+1D00-1DBF, U+1E00-1E9F, U+1EF2-1EFF, U+2020, U+20A0-20AB, U+20AD-20C0, U+2113, U+2C60-2C7F, U+A720-A7FF" }],
});

export const FONTS = `${inter.variable} ${interExt.variable} ${mono.variable} ${monoExt.variable}`;
