/** The controller's bounds, in bytes. Everything else here is advice, given in the page and sent nowhere. */
export const PASSWORD_MIN = 12;
export const PASSWORD_MAX = 256;

const COMMON = ["password", "sentinel", "qwerty", "letmein", "welcome", "admin", "123456", "iloveyou", "monkey", "dragon"];

export type Strength = 0 | 1 | 2 | 3 | 4;
export const STRENGTH = ["Too short", "Weak", "Fair", "Good", "Strong"] as const;

/** Why the controller would refuse this password, or null. */
export function passwordProblem(password: string): string | null {
  const bytes = new TextEncoder().encode(password).length;
  if (!password) return "Enter a password.";
  if (bytes < PASSWORD_MIN) return `Use at least ${PASSWORD_MIN} characters. A few unrelated words are long and easy to remember.`;
  if (bytes > PASSWORD_MAX) return `Use at most ${PASSWORD_MAX} characters.`;
  if (!password.trim()) return "A password cannot be only spaces.";
  return null;
}

/** `context`: what somebody who knows the person would try first, such as their address. */
export function passwordAdvice(password: string, context: string[] = []): { strength: Strength; hint: string } {
  const problem = passwordProblem(password);
  if (problem) return { strength: 0, hint: problem };
  const lower = password.toLowerCase();
  const own = context.flatMap((text) => text.toLowerCase().split(/[^a-z0-9]+/)).filter((word) => word.length >= 4);
  const hints: string[] = [];
  let score = password.length >= 20 ? 3 : password.length >= 16 ? 2 : 1;
  if ([/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((kind) => kind.test(password)).length >= 3) score++;
  if (new Set(password).size < 5) {
    score -= 2;
    hints.push("Repeat fewer characters.");
  }
  if (COMMON.some((word) => lower.includes(word))) {
    score--;
    hints.push("Avoid common words.");
  }
  if (own.some((word) => lower.includes(word))) {
    score--;
    hints.push("Avoid your own name and address.");
  }
  const strength = Math.max(1, Math.min(4, score)) as Strength;
  if (strength < 3) hints.push("Longer is stronger: aim for 20 characters.");
  return { strength, hint: hints[0] ?? "" };
}
