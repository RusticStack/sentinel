import type { Route } from "next";

/** The top-level places. A place appears here when its page exists. */
export const NAV: { label: string; href: Route; key: string; covers: (path: string) => boolean }[] = [
  { label: "Runs", href: "/", key: "r", covers: (path) => path === "/" || path.startsWith("/runs/") },
];
