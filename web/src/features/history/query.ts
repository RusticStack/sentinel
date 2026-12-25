/** What the history pages read from their address. Anything the controller would refuse is dropped here. */
const REPO = /^[A-Za-z0-9._-]{1,100}\/[A-Za-z0-9._-]{1,128}$/;
const ATTEMPT = /^att_[0-9a-f-]{36}$/;

type Raw = Record<string, string | string[] | undefined>;
const one = (raw: Raw, name: string) => (typeof raw[name] === "string" ? raw[name] : undefined);

export function repositoryOf(raw: Raw): { repo: string; tenant: string; name: string } | null {
  const repo = one(raw, "repo")?.trim() ?? "";
  if (!REPO.test(repo)) return null;
  const [tenant = "", name = ""] = repo.split("/", 2);
  return { repo, tenant, name };
}

/** One of a page's window sizes, or its usual one. */
export function windowOf(raw: Raw, name: string, sizes: readonly string[], usual: string): string {
  const value = one(raw, name);
  return value && sizes.includes(value) ? value : usual;
}

export function textOf(raw: Raw, name: string, most: number): string {
  const value = one(raw, name) ?? "";
  // The controller counts bytes.
  return new TextEncoder().encode(value).length <= most ? value : "";
}

export function attemptOf(raw: Raw, name: string): string | null {
  const value = one(raw, name);
  return value && ATTEMPT.test(value) ? value : null;
}
