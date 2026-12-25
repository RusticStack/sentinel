/** The key inside an `otpauth://` address, in groups of four for typing, or null when there is none. */
export function totpKey(uri: string): string | null {
  const query = uri.indexOf("?");
  if (!uri.startsWith("otpauth://") || query < 0) return null;
  const key = new URLSearchParams(uri.slice(query + 1)).get("secret")?.replace(/=+$/, "").toUpperCase();
  return key && /^[A-Z2-7]+$/.test(key) ? key.replace(/(.{4})(?=.)/g, "$1 ") : null;
}
