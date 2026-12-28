/**
 * Where a line goes on in the next row. It is worked out here and not left to the browser, because the place of every
 * line below depends on it. A row ends after a space or between the parts of a path or a name, and inside a word only
 * when the word is longer than a row.
 */
const SPACE = 0x20;
const TAB = 0x09;
const WIDE = /[\u1100-\u115f\u2e80-\ua4cf\uac00-\ud7a3\uf900-\ufaff\ufe30-\ufe6f\uff00-\uff60\uffe0-\uffe6\ud83c-\ud83e]/;

const isDigit = (code: number) => code >= 48 && code <= 57;
/** / . _ - , ; = and ::, but not one colon: it stands between a file and its line. */
const parts = (text: string, i: number) => {
  switch (text.charCodeAt(i)) {
    case 0x2f:
    case 0x5f:
    case 0x2d:
    case 0x2c:
    case 0x3b:
    case 0x3d:
      return true;
    case 0x2e:
      return !(isDigit(text.charCodeAt(i - 1)) && isDigit(text.charCodeAt(i + 1)));
    case 0x3a:
      return text[i - 1] === ":" || text[i + 1] === ":";
    default:
      return false;
  }
};

/** Whether a row may end before `i`: after a space, and after the signs behind a word but not after those before one. */
export function mayBreak(text: string, i: number): boolean {
  const before = text.charCodeAt(i - 1);
  const next = text.charCodeAt(i);
  if (before === SPACE || before === TAB) return next !== SPACE && next !== TAB;
  if (next === SPACE || next === TAB || !parts(text, i - 1) || parts(text, i)) return false;
  let first = i - 1;
  while (first > 0 && parts(text, first - 1)) first--;
  const word = text.charCodeAt(first - 1);
  return first > 0 && word !== SPACE && word !== TAB;
}

/** The columns that a character takes when it begins at `column`. */
export function widthAt(text: string, i: number, column: number): number {
  const code = text.charCodeAt(i);
  if (code < 0x7f) return code === TAB ? 8 - (column % 8) : 1;
  if (code >= 0xdc00 && code <= 0xdfff) return 0;
  return WIDE.test(text[i]!) ? 2 : 1;
}

/** Where each row of a text ends, the last one too. Spaces that a row has no room for stay at its end. */
export function rowEnds(text: string, columns: number): number[] {
  const ends: number[] = [];
  let begin = 0;
  let column = 0;
  let good = 0;
  for (let i = 0; i < text.length; i++) {
    if (i > begin && mayBreak(text, i)) good = i;
    const code = text.charCodeAt(i);
    const width = widthAt(text, i, column);
    if (code !== SPACE && code !== TAB && column + width > columns && i > begin) {
      begin = good > begin ? good : i;
      ends.push(begin);
      column = 0;
      i = begin - 1;
      continue;
    }
    column += width;
  }
  ends.push(text.length);
  return ends;
}
