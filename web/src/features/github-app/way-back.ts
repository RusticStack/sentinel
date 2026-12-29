import type { Route } from "next";
import { organizationHref } from "@/lib/places";

const LEFT_FOR = "sentinel-github-for";

/** GitHub sends everybody back to the same two pages. This tab remembers whose organization it left for; null is the shared App. */
export function leavesFor(slug: string | null) {
  try {
    if (slug) sessionStorage.setItem(LEFT_FOR, slug);
    else sessionStorage.removeItem(LEFT_FOR);
  } catch {
    // A browser that stores nothing leads back to the general page.
  }
}

/** Where somebody whom GitHub sent back goes on. */
export function cameFrom(): Route {
  try {
    const slug = sessionStorage.getItem(LEFT_FOR);
    if (slug) return organizationHref(slug, "github");
  } catch {}
  return "/setup/github";
}
