"use client";
import type { Route } from "next";
import { useEffect, useRef } from "react";
import { Link } from "@/components/ui/link";

export interface SectionLink {
  label: string;
  href: Route;
  /** What waits there. Nothing is shown for none. */
  count?: number;
}

/** The pages of one place, in one row under the top bar. On a phone the row scrolls, with the current page in view. */
export function SectionLinks({ label, sections, current }: { label: string; sections: SectionLink[]; current: Route }) {
  const row = useRef<HTMLUListElement>(null);
  useEffect(() => {
    const list = row.current;
    const link = list?.querySelector<HTMLElement>("[aria-current]");
    if (list && link) list.scrollLeft = link.offsetLeft - (list.clientWidth - link.offsetWidth) / 2;
  }, [current]);
  return (
    <nav aria-label={label} className="border-b">
      <ul ref={row} className="relative flex gap-5 overflow-x-auto px-(--gutter) [scrollbar-width:none]">
        {sections.map((section) => (
          <li key={section.href} className="shrink-0">
            <Link
              href={section.href}
              aria-current={section.href === current ? "page" : undefined}
              className="flex h-10 items-center border-b-2 border-transparent pt-0.5 text-muted-foreground transition-colors -outline-offset-2! hover:text-foreground aria-[current]:border-foreground aria-[current]:text-foreground"
            >
              {section.label}
              {section.count ? <span className="ml-1.5 text-xs text-faint">{section.count}</span> : null}
            </Link>
          </li>
        ))}
      </ul>
    </nav>
  );
}
