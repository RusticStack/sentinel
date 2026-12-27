import type { Route } from "next";
import type { ReactNode } from "react";
import { Breadcrumb, BreadcrumbLink, BreadcrumbPage } from "@/components/ui/breadcrumb";
import { SearchButton, SidebarToggle } from "./toggle";

/**
 * The first thing in every page: where it is, and at the right one or two buttons and a menu. `heading` where the page
 * has no sentence of its own under the bar: its name is then the page's `h1`.
 */
export function TopBar({ trail = [], page, heading, children }: { trail?: { label: string; href: Route }[]; page: string; heading?: boolean; children?: ReactNode }) {
  return (
    <header className="sticky top-0 z-20 flex h-12 shrink-0 items-center gap-1.5 border-b bg-background pr-2 pl-2 md:top-2 md:rounded-t-lg md:pr-(--gutter) md:pl-3">
      <SidebarToggle />
      {heading && !trail.length ? (
        <h1 className="min-w-0 flex-1 truncate text-sm font-medium" title={page}>
          {page}
        </h1>
      ) : (
        <Breadcrumb className="flex-1">
          {trail.map(({ label, href }, at) => (
            <BreadcrumbLink key={href} href={href} className={at < trail.length - 1 ? "max-sm:hidden" : ""}>
              {label}
            </BreadcrumbLink>
          ))}
          <BreadcrumbPage>{page}</BreadcrumbPage>
        </Breadcrumb>
      )}
      <div className="flex shrink-0 items-center gap-2">
        {children}
        <SearchButton />
      </div>
    </header>
  );
}
