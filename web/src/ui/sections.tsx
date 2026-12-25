"use client";
import type { Route } from "next";
import { usePathname } from "next/navigation";
import type { ReactNode } from "react";
import { Link } from "./link";

export interface Section {
  label: string;
  href: Route;
}

/** The pages of one place beside what they show; above it, and folded away, where there is no room beside. */
export function Sections({ label, sections, children }: { label: string; sections: Section[]; children: ReactNode }) {
  const path = usePathname();
  // The first section is the place's own address, which every other one starts with.
  const current = sections.findLast(({ href }, i) => (i ? path === href || path.startsWith(`${href}/`) : true));
  const list = (className: string) => (
    <ul className={className}>
      {sections.map((section) => (
        <li key={section.href}>
          <Link
            href={section.href}
            aria-current={section === current ? "page" : undefined}
            className="flex min-h-8 items-center rounded-control px-3 hover:bg-surface aria-[current]:bg-raised aria-[current]:font-semibold"
          >
            {section.label}
          </Link>
        </li>
      ))}
    </ul>
  );
  return (
    <div className="mt-5 grid grid-cols-[minmax(0,1fr)] gap-x-10 gap-y-6 lg:grid-cols-[11rem_minmax(0,1fr)]">
      <nav aria-label={label} className="lg:-ml-3">
        {/* A new page starts with the list folded again. */}
        <details key={path} className="rounded-control border border-edge lg:hidden">
          <summary className="min-h-8 px-3 py-1.5">
            Section: <strong className="font-semibold">{current?.label}</strong>
          </summary>
          {list("border-t border-line p-1")}
        </details>
        {list("sticky top-16 space-y-0.5 max-lg:hidden")}
      </nav>
      <div className="min-w-0">{children}</div>
    </div>
  );
}
