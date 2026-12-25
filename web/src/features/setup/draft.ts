/** The answers of the setup wizard. The setup token and the password are not among them: those are never stored. */
export interface Answers {
  email: string;
  display_name: string;
  registration: "closed" | "invite-only" | "approval-required";
  tenant_creation: "super-admin-only" | "approved-users";
  instance_name: string;
  base_url: string;
  organization: string;
  personal_namespace: string;
}

export const EMPTY: Answers = {
  email: "",
  display_name: "",
  registration: "invite-only",
  tenant_creation: "super-admin-only",
  instance_name: "Sentinel",
  base_url: "",
  organization: "",
  personal_namespace: "",
};

const CHOICES: Partial<Record<keyof Answers, string[]>> = {
  registration: ["closed", "invite-only", "approval-required"],
  tenant_creation: ["super-admin-only", "approved-users"],
};

/** Only the named answers, whatever else is in the object: nothing secret may get into storage through here. */
export function packDraft(answers: Answers, step: number): string {
  return JSON.stringify({ step, ...Object.fromEntries(Object.keys(EMPTY).map((name) => [name, answers[name as keyof Answers]])) });
}

/** Storage can hold anything, so each answer is taken only when it is one. */
export function unpackDraft(raw: string | null, lastStep: number): { answers: Answers; step: number } {
  let stored: Record<string, unknown> = {};
  try {
    stored = JSON.parse(raw ?? "{}") ?? {};
  } catch {
    // Not ours: start empty.
  }
  const answers = { ...EMPTY };
  for (const name of Object.keys(EMPTY) as (keyof Answers)[]) {
    const value = stored[name];
    if (typeof value === "string" && value.length <= 2048 && (CHOICES[name]?.includes(value) ?? true)) Object.assign(answers, { [name]: value });
  }
  const step = Number.isInteger(stored.step) ? Math.max(0, Math.min(lastStep, stored.step as number)) : 0;
  return { answers, step };
}

const KEY = "sentinel-setup-draft";

export function loadDraft(lastStep: number) {
  try {
    return unpackDraft(sessionStorage.getItem(KEY), lastStep);
  } catch {
    return unpackDraft(null, lastStep);
  }
}

export function saveDraft(draft: { answers: Answers; step: number } | null) {
  try {
    if (draft) sessionStorage.setItem(KEY, packDraft(draft.answers, draft.step));
    else sessionStorage.removeItem(KEY);
  } catch {
    // Without storage a reload starts over.
  }
}
