import type { Route } from "next";

/** Where G and a key lead, in the order of the sidebar. */
export interface Place {
  label: string;
  href: Route;
  key: string;
  /** What somebody may call it who comes from elsewhere. */
  words?: string[];
}

const under = (href: string) => (path: string) => path === href || path.startsWith(`${href}/`);

export const isAt = (href: string, path: string) => (href === "/" ? path === "/" : under(href)(path));

/** `settings`: the organization of the scope, or the list of them. The controller refuses what a reader may not open. */
export const placesFor = ({ settings, platform }: { settings: Route; platform: boolean }): Place[] => [
  { label: "Overview", href: "/", key: "o" },
  { label: "Runs", href: "/runs", key: "r" },
  { label: "Queue", href: "/queue", key: "q" },
  { label: "Workers", href: "/workers", key: "w", words: ["servers", "machines", "runners"] },
  { label: "History", href: "/history", key: "h" },
  { label: "Settings", href: settings, key: "s" },
  ...(platform ? [{ label: "Platform", href: "/platform" as Route, key: "p" }] : []),
  { label: "Account", href: "/account", key: "a" },
];
