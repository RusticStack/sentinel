import type { Route } from "next";
import type { ReactNode } from "react";
import { Breadcrumb, BreadcrumbLink, BreadcrumbPage } from "@/components/ui/breadcrumb";
import { PanelLeftIcon } from "@/components/ui/icons";

/* Holds the place of the shell's own until that is here. */
export function TopBar({ trail = [], page, children }: { trail?: { label: string; href: Route }[]; page: string; children?: ReactNode }) {
  return (
    <header className="sticky top-0 z-20 flex h-12 items-center gap-3 border-b bg-background px-(--gutter) md:top-2">
      <PanelLeftIcon className="size-4 shrink-0 text-faint" />
      <Breadcrumb className="flex-1">
        {trail.map(({ label, href }) => (
          <BreadcrumbLink key={href} href={href}>
            {label}
          </BreadcrumbLink>
        ))}
        <BreadcrumbPage>{page}</BreadcrumbPage>
      </Breadcrumb>
      {children ? <div className="flex shrink-0 items-center gap-2">{children}</div> : null}
    </header>
  );
}
