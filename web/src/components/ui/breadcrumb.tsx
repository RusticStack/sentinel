import type { ComponentProps, ReactNode } from "react";
import { cn } from "@/lib/utils";
import { ChevronRightIcon } from "./icons";
import { Link } from "./link";

/** The way here. Its last entry, `BreadcrumbPage`, gives way before the ones above it do. */
export function Breadcrumb({ className, children }: { className?: string; children: ReactNode }) {
  return (
    <nav aria-label="Breadcrumb" data-slot="breadcrumb" className={cn("min-w-0", className)}>
      <ol className="flex min-w-0 items-center gap-1.5 text-sm">{children}</ol>
    </nav>
  );
}

export function BreadcrumbLink({ className, ...props }: ComponentProps<typeof Link>) {
  return (
    <li className="flex shrink-0 items-center gap-1.5">
      <Link className={cn("text-muted-foreground transition-colors hover:text-foreground", className)} {...props} />
      <ChevronRightIcon className="size-3.5 text-faint" />
    </li>
  );
}

export function BreadcrumbPage({ children }: { children: string }) {
  return (
    <li className="min-w-0 truncate font-medium" aria-current="page" title={children}>
      {children}
    </li>
  );
}
