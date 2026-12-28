/** The account, first-run setup and GitHub App parts of the controller's JSON, checked like the rest of `types.ts`. */

export interface Security {
  /** The account has a password; one that only signs in with GitHub has none. */
  password: boolean;
  mfa: { enrolled: boolean; pending: boolean; recovery_codes_remaining: number };
  identities: { provider: string; linked_ms: number }[];
  /** This deployment offers linking a GitHub account. */
  github_link: boolean;
}

/** An app that signed in as the account: the CLI, an MCP client or another OAuth client. */
export interface Grant {
  id: string;
  user: string;
  client_id: string;
  kind: "authorization_code" | "device" | "service";
  scope: string;
  tenant: string | null;
  repo: string | null;
  name: string | null;
  created_ms: number;
  expires_ms: number;
  last_used_ms: number | null;
  revoked: boolean;
}

export interface Grants {
  grants: Grant[];
}

/** One browser in which the account is signed in. */
export interface Session {
  id: string;
  created_ms: number;
  last_seen_ms: number;
  address: string | null;
  /** The browser's own name for itself, cut to something short. */
  agent: string | null;
  current: boolean;
}

export interface Sessions {
  sessions: Session[];
}

/** How a confirmation link travels: by email, or handed over by the operator where no mail is sent. */
export type Delivery = "email" | "operator";

export interface Accepted {
  status: "accepted";
  verification: Delivery;
}

export type InvitationOutcome =
  | { status: "joined"; tenant: string }
  | { status: "redeemed" }
  | { status: "already_member" }
  | { status: "verification_sent"; verification: Delivery };

export interface SetupStatus {
  /** No administrator exists yet, so the first-run wizard may create one. */
  open: boolean;
  mail_configured: boolean;
}

export interface SetupDone {
  user: string;
  csrf: string;
  organization: string | null;
  personal_namespace: string | null;
  mfa_enrollment: string;
}

export type MailTest =
  | { sent: true }
  | { sent: false; failure: "not_configured" | "invalid_settings" | "transient" | "permanent"; reason: string };

export interface GithubAppFacts {
  id: number;
  /** The names are null while GitHub has not described an App that files configure. */
  slug: string | null;
  name: string | null;
  html_url: string | null;
  owner: string | null;
}

export interface GithubApp {
  configured: boolean;
  source: "files" | "manifest" | null;
  app: GithubAppFacts | null;
  /** This and `webhook_url` and `create_refusal` are for platform administrators, and null for others. */
  public_url: string | null;
  webhook_url: string | null;
  webhook_reachable: boolean;
  reason: "no_public_url" | "not_https" | "private_address" | "tailnet_only" | "single_label_host" | null;
  can_create: boolean;
  create_refusal: "files" | "configured" | "no_public_url" | "public_url_has_path" | "no_master_key" | null;
  install_url: string | null;
}

export interface GithubManifest {
  action_url: string;
  manifest: string;
  state: string;
  expires_ms: number;
}
