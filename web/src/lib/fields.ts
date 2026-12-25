/** Checks a form can make before it asks the controller. Each returns what to change, or null. */

export function emailProblem(text: string): string | null {
  const email = text.trim();
  if (!email) return "Enter an email address.";
  return email.length <= 254 && /^[^\s@]{1,64}@[^\s@]+\.[^\s@]+$/.test(email) ? null : "Enter a whole address, such as name@example.com.";
}

/** The name of an organization or a personal namespace. */
export function slugProblem(slug: string): string | null {
  if (slug.length < 2 || slug.length > 63) return "Use 2 to 63 characters.";
  if (!/^[a-z0-9-]+$/.test(slug)) return "Use lowercase letters, digits and hyphens.";
  return slug.startsWith("-") || slug.endsWith("-") ? "Do not start or end with a hyphen." : null;
}

export function originProblem(text: string): string | null {
  let url: URL;
  try {
    url = new URL(text.trim());
  } catch {
    return "Enter the whole address, such as https://ci.example.com.";
  }
  if (url.protocol !== "https:" && url.protocol !== "http:") return "Start the address with https://.";
  if (url.username || url.password) return "Leave the user name and password out of the address.";
  return url.search || url.hash ? "Leave out everything from the ? or # on." : null;
}
