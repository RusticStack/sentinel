import type { Route } from "next";

interface Place {
  label: string;
  href: Route;
  key: string;
  covers: (path: string) => boolean;
  /** Shown to platform administrators only. The controller refuses everybody else anyway. */
  admin?: true;
}

const under = (href: string) => (path: string) => path === href || path.startsWith(`${href}/`);

/** The top-level places. A place appears here when its page exists. */
export const NAV: Place[] = [
  { label: "Runs", href: "/", key: "r", covers: (path) => path === "/" || path.startsWith("/runs/") },
  { label: "Queue", href: "/queue", key: "q", covers: under("/queue") },
  { label: "History", href: "/history", key: "h", covers: under("/history") },
  { label: "Workers", href: "/workers", key: "w", covers: under("/workers") },
  { label: "Organizations", href: "/organizations", key: "o", covers: under("/organizations") },
  { label: "Platform", href: "/platform", key: "p", covers: under("/platform"), admin: true },
];

export const placesFor = (admin: boolean) => (admin ? NAV : NAV.filter((place) => !place.admin));
