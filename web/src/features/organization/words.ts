import type { Role } from "@/api/administration.ts";

export const ROLES: { value: Role; label: string; hint: string }[] = [
  { value: "reader", label: "Reader", hint: "Sees the runs of the repositories they are given." },
  { value: "operator", label: "Operator", hint: "Can also start and cancel runs there, where they are given that." },
  { value: "admin", label: "Administrator", hint: "Has every repository, and manages people, secrets and storage." },
];

export const roleName = (role: string | null) => ROLES.find(({ value }) => value === role)?.label ?? "Unknown";
