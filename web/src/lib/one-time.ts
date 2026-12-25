/**
 * One-time links carry their secret behind the `#`, which no server, proxy or log ever sees. A page reads it once, takes
 * it out of the address bar, and spends it only when the person says so: mail scanners open links too.
 */
const SHAPE = { verification: /^[0-9a-f]{64}$/i, invitation: /^sntl_[0-9a-f]{64}$/i };

export type OneTime = keyof typeof SHAPE;

export function fragmentToken(hash: string, kind: OneTime): string | null {
  if (!hash.startsWith("#") || hash.length > 512) return null;
  const all = new URLSearchParams(hash.slice(1)).getAll("token");
  const token = all[0]?.trim();
  return all.length === 1 && token && SHAPE[kind].test(token) ? token : null;
}

export const isSetupToken = (text: string) => SHAPE.verification.test(text.trim());

/** Reads the token from the address bar and clears it there. */
export function takeFragmentToken(kind: OneTime): string | null {
  const token = fragmentToken(location.hash, kind);
  if (location.hash) history.replaceState(null, "", location.pathname + location.search);
  return token;
}

const STASH = "sentinel-invitation";
const STASH_MS = 10 * 60_000;

/** An invitation waits in this tab, and for ten minutes at most, while the person signs in on another page. */
export const packInvitation = (token: string, now: number) => JSON.stringify({ token, until: now + STASH_MS });

export function unpackInvitation(raw: string | null, now: number): string | null {
  try {
    const { token, until } = JSON.parse(raw ?? "null") ?? {};
    return typeof token === "string" && SHAPE.invitation.test(token) && until > now && until <= now + STASH_MS ? token : null;
  } catch {
    return null;
  }
}

export function stashInvitation(token: string) {
  try {
    sessionStorage.setItem(STASH, packInvitation(token, Date.now()));
  } catch {
    // Without storage the person opens the link again after signing in.
  }
}

export function unstashInvitation(): string | null {
  try {
    const raw = sessionStorage.getItem(STASH);
    sessionStorage.removeItem(STASH);
    return unpackInvitation(raw, Date.now());
  } catch {
    return null;
  }
}
