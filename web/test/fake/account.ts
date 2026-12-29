/**
 * The fake controller's accounts: signing up, confirming, step-up, setup and the GitHub App. Its rules are the real
 * ones as far as a page can tell; its secrets are the constants below.
 */
import type { GithubApp, Grant, Security, Session, SetupStatus } from "../../src/api/types.ts";
import type { World } from "./data.ts";

export const PASSWORD = "correct horse";
export const CODE = "123456";
export const VERIFICATION = "ab".repeat(32);
export const INVITATION = `sntl_${"cd".repeat(32)}`;
export const SETUP_TOKEN = "ef".repeat(32);
/** The random part of the sign-in address of an organization with an App of its own. */
export const SIGN_IN_CODE = "5e".repeat(16);
/** The deployment's public address, which the controller puts in front of its own. */
const PUBLIC = "https://ci.example.test";
export const GITHUB_STATE = "s".repeat(43);
/** What the controller says to the `proof` beside something final, or null when it is right. */
export function unproven(security: Security, proof: any, name: string): { status: number; code: string; message: string; details?: Record<string, unknown> } | null {
  if (!proof) return { status: 400, code: "invalid_request", message: "proof: this cannot be taken back, so it needs the name and the password or a code", details: { field: "proof" } };
  if (proof.confirm !== name) return { status: 400, code: "invalid_request", message: "confirm must be the name of what this is about", details: { field: "confirm" } };
  if (!security.password && !security.mfa.enrolled) return { status: 403, code: "forbidden", message: "step-up required", details: { step_up: true } };
  if (security.password && proof.password !== PASSWORD) return { status: 403, code: "forbidden", message: "that password was not accepted", details: { reason: "wrong_password" } };
  if (security.mfa.enrolled && proof.code !== CODE) return { status: 403, code: "forbidden", message: "that code was not accepted", details: { reason: "wrong_code" } };
  return null;
}

const KEY = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const CODES = Array.from({ length: 10 }, (_, i) => `K7WM${i}-9QXT${i}`);

export interface AccountWorld {
  security: Security;
  grants: Grant[];
  sessions: Session[];
  setup: SetupStatus;
  registration: "closed" | "invite-only" | "approval-required";
  /** Whether links travel by email or by hand. */
  delivery: "email" | "operator";
  /** Links and invitations that still work. */
  verification: { password: string; joins: boolean } | null;
  invitation: "joined" | "already_member" | "verification_sent" | "redeemed" | "platform_administrator" | null;
  /** What GitHub sign-in finds. */
  github: "linked" | "nobody" | "nowhere";
  /** The shared App, as a platform administrator sees it. */
  app: GithubApp;
  /** The Apps that organizations have for themselves. */
  own: Record<string, GithubApp>;
  /** The account an organization's own App is installed on, while nobody has connected it. */
  installed: Record<string, string>;
  /** The organization whose App is being registered; null for the shared one. */
  creating: string | null;
  /** The account a visit to GitHub ended at, where it is not the one the App belongs to. */
  elsewhere: string | null;
}

const DAY = 86_400_000;

export function accountWorld(now: number): AccountWorld {
  const grant = (n: number, client_id: string, scope: string, extra: Partial<Grant> = {}): Grant => ({
    id: `grt_019b4c7e-000${n}-7000-8000-00000000000${n}`,
    user: "usr_1",
    client_id,
    kind: "authorization_code",
    scope,
    tenant: null,
    repo: null,
    name: null,
    created_ms: now - n * 9 * DAY,
    expires_ms: now + 60 * DAY,
    last_used_ms: now - n * 47 * 60_000,
    revoked: false,
    ...extra,
  });
  return {
    security: { password: true, mfa: { enrolled: false, pending: false, recovery_codes_remaining: 0 }, identities: [], github_links: [{ organization: null }], organization: null },
    grants: [
      grant(1, "sentinel-cli", "runs:read runs:write logs:read artifacts:read cache:read"),
      grant(2, "https://assistant.example/oauth/client.json", "runs:read logs:read", { tenant: "tnt_1", last_used_ms: null }),
      grant(3, "sentinel-cli", "runs:read", { kind: "device", revoked: true }),
    ],
    sessions: [
      { id: "ses_1", created_ms: now - 2 * DAY, last_seen_ms: now, address: "203.0.113.7", agent: "Firefox on Linux", current: true },
      { id: "ses_2", created_ms: now - 9 * DAY, last_seen_ms: now - 5 * 3_600_000, address: "2001:db8:85a3::8a2e:370:7334", agent: "Safari on iPhone", current: false },
      { id: "ses_3", created_ms: now - 20 * DAY, last_seen_ms: now - 12 * DAY, address: null, agent: null, current: false },
    ],
    setup: { open: false, mail_configured: false },
    registration: "approval-required",
    delivery: "email",
    verification: { password: PASSWORD, joins: false },
    invitation: "joined",
    github: "linked",
    app: NO_APP,
    own: {},
    installed: {},
    creating: null,
    elsewhere: null,
  };
}

export const APP: GithubApp = {
  app: { id: "gha_019b4c7e-0001-7000-8000-000000000001", github_id: 4242, slug: "acme-ci-7f3a", name: "Acme CI 7f3a", html_url: "https://github.com/apps/acme-ci-7f3a", owner: "acme", shared: true, usable: true },
  public_url: "https://ci.example.test",
  webhook_url: "https://ci.example.test/api/v1/hooks/github",
  sign_in_url: null,
  webhook_reachable: true,
  reason: null,
  can_create: false,
  create_refusal: "configured",
  install_url: "https://github.com/apps/acme-ci-7f3a/installations/new",
};

export const NO_APP: GithubApp = { ...APP, app: null, webhook_url: null, can_create: true, create_refusal: null, install_url: null };

/** The same App, registered by an organization for itself. */
export const OWN: GithubApp = { ...APP, app: { ...APP.app!, shared: false }, sign_in_url: `https://ci.example.test/login?organization=${SIGN_IN_CODE}` };

/** What an organization's page is told: its own App, or the shared one without the address of its events. */
function appOf({ account, tenants, me }: World, slug: string): GithubApp {
  const admin = me.super_admin || tenants.find((tenant) => tenant.slug === slug)?.role === "admin";
  const { webhook_url, can_create, create_refusal, ...app } = account.own[slug] ?? { ...account.app, webhook_url: null, can_create: account.app.app !== null || account.app.can_create, create_refusal: account.app.app ? null : account.app.create_refusal };
  return admin ? { ...app, webhook_url, can_create, create_refusal } : { ...app, public_url: null, webhook_url: null, sign_in_url: null, can_create: false, create_refusal: "forbidden" };
}

export interface Answer {
  status: number;
  body: unknown;
  headers?: Record<string, string>;
}

const answer = (status: number, body: unknown, headers?: Record<string, string>): Answer => ({ status, body, headers });
const refuse = (status: number, code: string, message: string, details?: object) => answer(status, { code, message, details });
const page = (status: number, text: string, headers?: Record<string, string>) =>
  answer(status, `<!doctype html><html lang="en"><title>Sentinel</title><h1>Sentinel</h1>${text}</html>`, { "content-type": "text/html", ...headers });

const session = (value: string) => ({ "set-cookie": `__Host-sentinel_session=${value}; Secure; HttpOnly; SameSite=Strict; Path=/${value ? "" : "; Max-Age=0"}` });

/** What anybody may ask for, signed in or not; null when it is none of it. */
export function publicRoute(state: World, key: string, url: URL, input: any, signedIn: boolean): Answer | null {
  const { account } = state;
  switch (key) {
    case "GET /api/v1/setup":
      return answer(200, account.setup);
    case "POST /api/v1/setup":
      if (!account.setup.open) return refuse(404, "not_found", "setup is not available");
      if (input.token !== SETUP_TOKEN) return refuse(403, "forbidden", "setup token refused", { reason: "setup_token" });
      if (input.organization === "taken") return refuse(409, "conflict", "that address or name is already taken");
      account.setup = { open: false, mail_configured: false };
      Object.assign(state.me, { username: "user-1f2e3d4c5b6a", display_name: input.display_name ?? input.email.split("@")[0], email: input.email, super_admin: true, mfa: false, stepped_up: true });
      state.tenants = [input.organization, input.personal_namespace].filter(Boolean).map((slug) => ({ slug, role: "admin", kind: slug === input.organization ? "organization" : "personal", membership: "app" }));
      state.repositories = Object.fromEntries(state.tenants.map(({ slug }) => [slug, []]));
      state.signedIn = true;
      return answer(
        201,
        { user: "usr_1", csrf: state.csrf, organization: input.organization ?? null, personal_namespace: input.personal_namespace ?? null, mfa_enrollment: "available" },
        session("fake"),
      );
    case "POST /api/v1/setup/mail-test":
      if (input.token !== SETUP_TOKEN) return refuse(403, "forbidden", "setup token refused", { reason: "setup_token" });
      return answer(200, input.to.startsWith("bad") ? { sent: false, failure: "permanent", reason: "422 validation_error" } : { sent: true });
    case "POST /api/v1/register":
      if (account.registration === "closed") return refuse(403, "forbidden", "registration is closed", { reason: "registration_closed" });
      if (account.registration === "invite-only" && !input.invitation) return refuse(403, "forbidden", "registration needs an invitation", { reason: "invitation_required" });
      if (input.invitation && !account.invitation) return refuse(403, "forbidden", "the invitation cannot be used", { reason: "invitation_unusable" });
      return answer(202, { status: "accepted", verification: account.delivery });
    case "POST /api/v1/email/resend":
      return answer(202, { status: "accepted", verification: account.delivery });
    case "POST /api/v1/email/verify": {
      const link = input.token === VERIFICATION ? account.verification : null;
      if (!link) return refuse(400, "invalid_request", "the link is invalid or has expired");
      if (input.password !== link.password && !(signedIn && !state.me.email_verified)) {
        return refuse(403, "forbidden", "enter the password of the account this link belongs to", { reason: "not_owner" });
      }
      account.verification = null;
      state.me.email_verified = true;
      return answer(200, { verified: true, joined: link.joins });
    }
    case "GET /api/v1/sign-in": {
      const code = url.searchParams.get("organization");
      if (code && Object.values(account.own).some((own) => own.sign_in_url?.endsWith(`=${code}`))) return answer(200, { github: `${PUBLIC}/auth/github/start?organization=${code}` });
      return answer(200, { github: account.github === "nowhere" ? null : `${PUBLIC}/auth/github/start` });
    }
    case "GET /auth/github/start":
      return page(200, `<p><a href="/auth/github/finish">Approve</a></p>`);
    case "GET /auth/github/finish":
      if (account.github === "nobody") return page(403, `<p>No active Sentinel account is linked to this GitHub account.</p><p><a href="/">Go to Sentinel</a></p>`);
      state.signedIn = true;
      return page(200, `<meta http-equiv="refresh" content="0; url=/"><p>Signed in with GitHub.</p>`, session("fake"));
    case "GET /device":
      return page(200, signedIn ? `<p>Enter the code your device shows.</p><p>${url.searchParams.get("user_code") ?? ""}</p>` : "<p>Sign in to approve a device.</p>");
  }
  return null;
}

/** What the signed-in person may ask for; null when it is not about the account. */
export function accountRoute(state: World, key: string, input: any): Answer | null {
  const { account, me } = state;
  const manifest = (slug: string | null, { owner, public: open = slug === null }: { owner: { kind: string; login?: string }; public?: boolean }) => {
    account.creating = slug;
    return answer(200, {
      action_url: `https://github.com/${owner.kind === "user" ? "" : `organizations/${owner.login}/`}settings/apps/new?state=${GITHUB_STATE}`,
      manifest: JSON.stringify({ name: "Acme CI 7f3a", public: open }),
      state: GITHUB_STATE,
      expires_ms: Date.now() + 600_000,
    });
  };
  const { mfa } = account.security;
  const cold = () => (me.stepped_up ? null : refuse(403, "forbidden", "step-up required", { step_up: true }));
  const accepted = () => answer(202, { status: "accepted", verification: account.delivery });
  switch (key) {
    case "GET /api/v1/me/security":
      return answer(200, account.security);
    case "GET /api/v1/grants":
      return answer(200, { grants: account.grants });
    case "GET /api/v1/me/sessions":
      // The browser that asks is always among them.
      return account.sessions.some(({ current }) => current) ? answer(200, { sessions: account.sessions }) : refuse(500, "internal", "the fake was given no session for this browser");
    case "POST /api/v1/step-up": {
      const right = input.method === "password" ? !mfa.enrolled && input.code === PASSWORD : input.method === "totp" ? input.code === CODE : input.code === CODES[0];
      if (!right) return refuse(403, "forbidden", "step-up refused", { step_up: true });
      me.stepped_up = true;
      return answer(200, { stepped_up: true, until_ms: Date.now() + 600_000 });
    }
    case "POST /api/v1/me/email":
      if (me.email_verified && me.email !== input.email) return cold() ?? accepted();
      Object.assign(me, { email: input.email, email_verified: false });
      return accepted();
    case "POST /api/v1/me/email/resend":
      return me.email && !me.email_verified ? accepted() : refuse(409, "conflict", "no address is waiting for verification");
    case "POST /api/v1/password":
      if (mfa.enrolled && !me.stepped_up) return cold();
      if (input.current !== PASSWORD) return refuse(403, "forbidden", "password change refused", { reason: "wrong_password" });
      state.signedIn = false;
      return answer(200, { ok: true, signed_out: true }, session(""));
    case "POST /api/v1/mfa/enroll":
      if (mfa.enrolled) return refuse(409, "conflict", "not allowed from the current state");
      if (account.security.password && input.password !== PASSWORD) return refuse(403, "forbidden", "enrollment refused", { reason: "wrong_password" });
      if (!account.security.password && !me.stepped_up) return refuse(403, "forbidden", "sign in again to enroll a second factor", { reauthenticate: true });
      mfa.pending = true;
      return answer(200, { provisioning_uri: `otpauth://totp/Sentinel:dana?secret=${KEY}&issuer=Sentinel&algorithm=SHA1&digits=6&period=30` });
    case "POST /api/v1/mfa/enroll/confirm":
      if (!mfa.pending) return refuse(404, "not_found", "no enrollment in progress");
      if (input.code !== CODE) return refuse(403, "forbidden", "code refused", { reason: "wrong_code" });
      account.security.mfa = { enrolled: true, pending: false, recovery_codes_remaining: 10 };
      Object.assign(me, { mfa: true, stepped_up: true });
      return answer(200, { recovery_codes: CODES, stepped_up: true, until_ms: Date.now() + 600_000 });
    case "POST /api/v1/mfa/recovery-codes":
      if (cold()) return cold();
      mfa.recovery_codes_remaining = 10;
      return answer(200, { recovery_codes: CODES });
    case "POST /api/v1/identities/github/link":
      return cold() ?? answer(200, { authorize_url: "https://github.com/login/oauth/authorize?client_id=x", expires_in: 600 });
    case "POST /api/v1/invitations/accept": {
      const status = input.token === INVITATION ? account.invitation : null;
      if (!status) return refuse(404, "not_found", "invitation not found");
      if (status === "platform_administrator") return refuse(403, "forbidden", "an invitation made on the machine does not work for a platform administrator", { reason: status, tenant: "acme" });
      if (status === "joined") return answer(200, { status, tenant: "acme" });
      return status === "verification_sent" ? answer(202, { status, verification: account.delivery }) : answer(200, { status });
    }
    case "GET /api/v1/github/app":
      return me.super_admin ? answer(200, account.app) : refuse(403, "forbidden", "not permitted");
    case "DELETE /api/v1/github/app": {
      const { app } = account.app;
      const wrong = unproven(account.security, input?.proof, app?.name ?? "");
      if (wrong) return refuse(wrong.status, wrong.code, wrong.message, wrong.details);
      account.app = NO_APP;
      return answer(200, { removed: app !== null, html_url: app?.html_url ?? null });
    }
    case "POST /api/v1/github/app/manifest":
      return cold() ?? manifest(null, input);
    case "POST /api/v1/github/app/conversion":
      if (input.state !== GITHUB_STATE) return refuse(404, "not_found", "this GitHub setup link is not valid any more");
      if (account.creating) {
        account.own[account.creating] = { ...OWN };
        account.creating = null;
        return answer(200, { app: OWN.app, install_url: `${OWN.install_url}?state=${GITHUB_STATE}` });
      }
      account.app = APP;
      return answer(200, { app: APP.app, install_url: APP.install_url });
    case "POST /api/v1/github/app/installation":
      if (input.state !== GITHUB_STATE) return refuse(404, "not_found", "this GitHub setup link is not valid any more");
      if (!account.security.identities.length) return refuse(403, "forbidden", "link your GitHub account first", { reason: "link_github" });
      if (account.elsewhere && input.account !== account.elsewhere)
        return refuse(409, "conflict", "the App was installed on another account than expected; nothing is connected", {
          reason: "another_account",
          tenant: "acme",
          account: account.elsewhere,
          owner: "acme-inc",
          install_url: `https://github.com/apps/acme-ci-7f3a/installations/new/permissions?suggested_target_id=9000&state=${GITHUB_STATE}`,
          state: GITHUB_STATE,
        });
      return answer(200, { tenant: "acme", account: account.elsewhere ?? "acme-inc" });
  }
  const ended = key.match(/^DELETE \/api\/v1\/me\/sessions\/(\w+)$/)?.[1];
  if (ended) {
    const found = account.sessions.find(({ id }) => id === ended);
    if (!found) return refuse(404, "not_found", "session not found");
    account.sessions = account.sessions.filter((each) => each !== found);
    if (found.current) state.signedIn = false;
    return answer(200, { session: ended, revoked: true }, found.current ? session("") : undefined);
  }
  const revoked = key.match(/^DELETE \/api\/v1\/grants\/(\w+-.*)$/)?.[1];
  if (revoked) {
    const grant = account.grants.find(({ id }) => id === revoked);
    // It may be a service account's, which `office.ts` holds.
    if (!grant) return null;
    grant.revoked = true;
    return answer(200, { grant: grant.id, revoked: true });
  }
  const looked = key.match(/^(GET|POST) \/api\/v1\/tenants\/([^/]+)\/github\/app\/installation$/);
  if (looked) {
    const [, verb, slug = ""] = looked;
    if (state.tenants.find((tenant) => tenant.slug === slug)?.role !== "admin" && !me.super_admin) return refuse(403, "forbidden", "not permitted");
    const on = account.installed[slug] ?? null;
    if (verb === "GET") return answer(200, { account: on });
    if (!on) return refuse(409, "conflict", "the App is not installed on the account that owns it", { reason: "not_installed" });
    delete account.installed[slug];
    return answer(200, { tenant: slug, account: on });
  }
  const [, verb, slug = "", rest] = key.match(/^(\w+) \/api\/v1\/tenants\/([^/]+)\/github\/app(\/manifest|\/sign-in-address)?$/) ?? [];
  if (verb) {
    const role = state.tenants.find((tenant) => tenant.slug === slug)?.role;
    if (!role && !me.super_admin) return refuse(404, "not_found", "not found");
    if (verb === "GET") return answer(200, appOf(state, slug));
    if (role !== "admin" && !me.super_admin) return refuse(403, "forbidden", "not permitted");
    if (rest && cold()) return cold();
    if (rest === "/sign-in-address") {
      const own = account.own[slug];
      if (!own) return refuse(404, "not_found", "not found");
      own.sign_in_url = `https://ci.example.test/login?organization=${"6f".repeat(16)}`;
      return answer(200, own);
    }
    if (rest) return manifest(slug, input);
    const { app } = account.own[slug] ?? NO_APP;
    const wrong = unproven(account.security, input?.proof, app?.name ?? "");
    if (wrong) return refuse(wrong.status, wrong.code, wrong.message, wrong.details);
    delete account.own[slug];
    return answer(200, { removed: app !== null, html_url: app?.html_url ?? null });
  }
  const install = key.match(/^POST \/api\/v1\/tenants\/([^/]+)\/github\/installation-url$/)?.[1];
  if (install) return answer(200, { install_url: `https://github.com/apps/acme-ci-7f3a/installations/new?state=${GITHUB_STATE}`, expires_ms: Date.now() + 600_000 });
  return null;
}
