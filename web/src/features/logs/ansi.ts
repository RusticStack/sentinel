/** Terminal escapes: SGR sequences colour the text, every other one is dropped. */
const ESCAPE = /\x1b\[([0-?]*)[ -/]*([@-~])|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[ -/]*[0-~]/g;

const COLORS = ["text-faint", "text-ansi-red", "text-ansi-green", "text-ansi-yellow", "text-ansi-blue", "text-ansi-magenta", "text-ansi-cyan", ""];

export interface Span {
  text: string;
  /** Class names, or "" for plain text. */
  look: string;
}

export const plain = (text: string) => (text.includes("\x1b") ? text.replace(ESCAPE, "") : text);

/** What a terminal would show of one line: a carriage return starts the line over, as progress bars do. */
export function settled(line: string): string {
  const text = line.endsWith("\r") ? line.slice(0, -1) : line;
  const restart = text.lastIndexOf("\r");
  return restart < 0 ? text : text.slice(restart + 1);
}

export function spans(text: string): Span[] {
  if (!text.includes("\x1b")) return [{ text, look: "" }];
  const out: Span[] = [];
  let color = "";
  let bold = false;
  let dim = false;
  let from = 0;
  const flush = (to: number) => {
    if (to > from) {
      out.push({ text: text.slice(from, to), look: [color, bold && "font-semibold", dim && "opacity-60"].filter(Boolean).join(" ") });
    }
  };
  for (const match of text.matchAll(ESCAPE)) {
    flush(match.index);
    from = match.index + match[0].length;
    if (match[2] !== "m") continue;
    const codes = (match[1] || "0").split(";").map(Number);
    for (let i = 0; i < codes.length; i++) {
      const code = codes[i]!;
      if (code === 0) {
        color = "";
        bold = dim = false;
      } else if (code === 1) bold = true;
      else if (code === 2) dim = true;
      else if (code === 22) bold = dim = false;
      else if (code >= 30 && code <= 37) color = COLORS[code - 30]!;
      else if (code >= 90 && code <= 97) color = COLORS[code - 90]!;
      else if (code === 39) color = "";
      // 256-colour and true-colour codes carry operands that must not be read as codes of their own.
      else if (code === 38 || code === 48) i += codes[i + 1] === 5 ? 2 : codes[i + 1] === 2 ? 4 : 0;
    }
  }
  flush(text.length);
  return out;
}
