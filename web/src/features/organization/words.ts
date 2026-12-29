import type { Member, Role } from "@/api/administration.ts";

export const ROLES: { value: Role; label: string; many: string; /** What all of them may do. */ may: string; hint: string }[] = [
  { value: "reader", label: "Reader", many: "Readers", may: "See the runs of the repositories they are given.", hint: "Sees the runs of the repositories they are given." },
  { value: "operator", label: "Operator", many: "Operators", may: "See the repositories they are given, and start and cancel runs where their access includes it.", hint: "Sees the repositories they are given, and starts and cancels runs where their access includes it." },
  { value: "admin", label: "Administrator", many: "Administrators", may: "Have every repository, and manage people, secrets and storage.", hint: "Has every repository, and manages people, secrets and storage." },
];

export const roleName = (role: string | null) => ROLES.find(({ value }) => value === role)?.label ?? "Unknown";

export const memberName = (member: Member) => member.display_name || member.username || member.user;
export const invitationsPath = (slug: string) => `/api/v1/tenants/${encodeURIComponent(slug)}/invitations`;
export const memberPath = (slug: string, user: string) => `/api/v1/tenants/${encodeURIComponent(slug)}/members/${user}`;

/** What somebody was given in a repository. */
export const accessWords = (access: string[]) => [access.includes("run") ? "Read and run" : "Read", access.includes("run") && access.includes("publish") ? "publish" : "", access.includes("secrets") ? "set its secrets" : ""].filter(Boolean).join(", ");
