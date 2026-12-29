import { words } from "../../lib/format.ts";

/** What the audit calls an event, where its own name says it badly. */
const EVENTS: Record<string, string> = {
  bootstrap: "Set up the first administrator",
  "login-accepted": "Signed in",
  "login-rejected": "Sign-in refused",
  "login-locked": "Sign-in locked after too many tries",
  logout: "Signed out",
  "logout-all": "Signed out everywhere",
  "password-recovered": "Password set through recovery",
  "super-admin-granted": "Made platform administrator",
  "super-admin-revoked": "No longer platform administrator",
  "registration-admitted": "Registered",
  "registration-pending": "Applied for an account",
  "invitation-redeemed": "Invitation accepted",
  "policy-changed": "Registration policy changed",
  "installation-bound": "GitHub App connected",
  "installation-unbound": "GitHub App disconnected",
  "mfa-enrolled": "Second factor turned on",
  "mfa-disabled": "Second factor turned off",
  "mfa-enrollment-started": "Second factor being set up",
  "stepped-up": "Confirmed their identity",
  "step-up-failed": "Confirming their identity failed",
  "tenant-suspended": "Organization suspended",
  "tenant-reactivated": "Organization reactivated",
  "tenant-backing-changed": "Source of members changed",
  "membership-set": "Role given",
  "membership-removed": "Removed from an organization",
  "grant-changed": "Access to a repository changed",
  "pool-granted": "Pool opened to an organization",
  "pool-grant-revoked": "Pool withdrawn from an organization",
  "namespace-created": "Organization created",
  "worker-enrollment-issued": "Command for a worker created",
  "worker-enrollment-refused": "Worker refused",
  "worker-enrollment-revoked": "Command for a worker withdrawn",
  "worker-enrolled": "Worker added",
  "worker-uninstall-requested": "Removing a worker started",
  "worker-uninstalled": "Worker removed",
  "worker-policy-changed": "Settings of a worker changed",
  "oauth-grant-issued": "App connected",
  "oauth-grant-revoked": "App signed out",
  "oauth-refresh-replay": "Used-up app token tried again",
  "oauth-code-replay": "Used-up app code tried again",
  "oauth-consent-denied": "App refused",
  "oauth-device-approved": "Device approved",
  "oauth-device-denied": "Device refused",
  "service-grant-issued": "Token of a service account issued",
  "platform-override": "Acted as platform administrator",
  "mail-abandoned": "Email could not be delivered",
  "unverified-account-purged": "Unconfirmed account deleted",
  "github-member-joined": "Joined through GitHub",
  "github-member-role-changed": "Role changed through GitHub",
  "github-member-removed": "Removed through GitHub",
  "domain-auto-joined": "Joined through their email domain",
  "github-app-created": "GitHub App created",
  "github-app-state-refused": "Return from GitHub refused",
  "sign-in-address-renewed": "Sign-in address renewed",
  "runner-mode-changed": "Runners for GitHub Actions switched",
  "storage-threshold-notified": "Warned about storage",
  "storage-cleanup": "Had logs or artifacts deleted",
  "storage-cleanup-called-off": "Called a clean-up off",
  "retention-shortened": "Shortened how long logs or artifacts are kept",
  "retention-called-off": "Called a shorter time off",
};

export function eventWords(event: string): string {
  const text = EVENTS[event] ?? words(event).replaceAll("-", " ");
  return text.charAt(0).toUpperCase() + text.slice(1);
}

/** Worth a second look when nobody expected it. */
const ALARMS = new Set(["login-locked", "step-up-failed", "platform-override", "super-admin-granted", "mfa-disabled", "recovery-code-used", "oauth-refresh-replay", "oauth-code-replay", "worker-enrollment-refused", "github-app-state-refused"]);
export const isAlarm = (event: string) => ALARMS.has(event);
