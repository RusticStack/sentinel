/** Why a name cannot be an organization's, or null. The controller's rule, told before asking it. */
export function slugProblem(slug: string): string | null {
  if (!slug) return "Enter a name.";
  if (slug.length < 2) return "Use at least 2 characters.";
  if (/[^a-z0-9-]/.test(slug)) return "Use only lowercase letters, digits and hyphens.";
  if (slug.startsWith("-") || slug.endsWith("-")) return "A name cannot start or end with a hyphen.";
  return null;
}
