import type { GithubApp } from "@/api/types";

/** What GitHub sends back to the two return pages; anything of another shape is not passed on. */
export const GITHUB_RETURNS: Record<string, Record<string, RegExp>> = {
  "/setup/github/created": { code: /^[A-Za-z0-9_-]{1,128}$/, state: /^[A-Za-z0-9_-]{16,128}$/ },
  "/setup/github/installed": {
    installation_id: /^[1-9][0-9]{0,14}$/,
    setup_action: /^(install|update|request)$/,
    state: /^[A-Za-z0-9_-]{16,128}$/,
  },
};

/** The values of GitHub's return to `path`, each absent unless it has its shape. */
export function githubReturn(path: string, query: URLSearchParams): Record<string, string> {
  const found: Record<string, string> = {};
  for (const [name, shape] of Object.entries(GITHUB_RETURNS[path] ?? {})) {
    const value = query.get(name);
    if (value !== null && shape.test(value)) found[name] = value;
  }
  return found;
}

/** An address the controller names for the browser to go to. Never anything but HTTPS, and never with credentials. */
export function isGithubUrl(text: string): boolean {
  try {
    const url = new URL(text);
    return url.protocol === "https:" && !url.username && !url.password;
  } catch {
    return false;
  }
}

/** The account in what somebody typed: its name, or the address of its page. */
export const githubLogin = (text: string) => text.trim().replace(/^(https?:\/\/)?(www\.)?github\.com\/(orgs\/|organizations\/)?/i, "").replace(/[/?#].*$/, "").replace(/^@/, "");

export const isGithubLogin = (text: string) => /^[a-z0-9](?:[a-z0-9-]{0,37}[a-z0-9])?$/i.test(text);

export const CREATE_REFUSAL: Record<NonNullable<GithubApp["create_refusal"]>, string> = {
  configured: "There is a GitHub App already.",
  forbidden: "An administrator creates it.",
  no_public_url: "The controller has no public address to give GitHub. Set public_url in server.toml and restart it.",
  public_url_has_path: "The controller's public address has a path, and GitHub needs to return to a bare one. Set public_url to the address without the path and restart the controller.",
  no_master_key: "The controller has no master key to seal the App's credentials with. It makes one when it starts for the first time, so look in its log for why it could not, then restart it.",
};

export const UNREACHABLE: Record<NonNullable<GithubApp["reason"]>, string> = {
  no_public_url: "the controller has no public address",
  not_https: "the controller's public address is not HTTPS",
  private_address: "the controller's public address is private",
  tailnet_only: "the controller's public address is inside a private network",
  single_label_host: "the controller's public address is a name only your network knows",
};

export const INSTALL_REFUSAL: Record<string, string> = {
  foreign_installation: "GitHub says that installation belongs to another App.",
  cross_account: "The App was installed on a GitHub account that is not the one linked to yours.",
  not_org_owner: "Only an owner of the GitHub organization can connect it.",
  link_github: "Link your GitHub account first, so that Sentinel can see the installation is yours.",
  tenant_mismatch: "A GitHub organization can only be connected to an organization you administer, not to a personal namespace.",
  not_connectable: "This GitHub account cannot be connected here. Ask the administrator of this Sentinel.",
  not_installed: "It is not installed there any more. Install it on GitHub first.",
  not_configured: "There is no GitHub App that works. Create one first, or ask the administrator of this Sentinel.",
};

/** The random part of an organization's sign-in address. */
const SIGN_IN_CODE = /^[0-9a-f]{32}$/;

/** What to read to learn how people sign in at an address. Without a code, or with something else in its place, it is the general one. */
export const signInWays = (code: unknown) => (typeof code === "string" && SIGN_IN_CODE.test(code) ? `/api/v1/sign-in?organization=${code}` : "/api/v1/sign-in");

/** The link that accepts an invitation, and offers the way in through the organization's own App. */
export const invitationLink = (origin: string, token: string, code: string | null | undefined) => `${origin}/invitations/accept${code ? `?organization=${code}` : ""}#token=${token}`;

/**
 * The controller names its way to GitHub with its public address in front. The page is there already, so the path is
 * enough, and an address that leads anywhere else is no sign-in.
 */
export function signInStart(address: string | null | undefined): string | null {
  const found = address?.match(/^(?:https?:\/\/[^/?#\\\s]+)?(\/auth\/github\/start(?:\?[\w=&%.-]*)?)$/);
  return found?.[1] ?? null;
}
