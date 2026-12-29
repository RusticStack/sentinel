import type { ComponentProps, ReactNode } from "react";
import { cn } from "@/lib/utils";
import { ChevronRightIcon } from "./icons";
import { Link } from "./link";

/** The way here. Its last entry, `BreadcrumbPage`, gives way before the ones above it do, but on a phone after them. */
export function Breadcrumb({ className, children }: { className?: string; children: ReactNode }) {
  return (
    <nav aria-label="Breadcrumb" data-slot="breadcrumb" className={cn("min-w-0", className)}>
      <ol className="flex min-w-0 items-center gap-1.5 text-sm">{children}</ol>
    </nav>
  );
}

export function BreadcrumbLink({ className, ...props }: ComponentProps<typeof Link>) {
  return (
    <li className={cn("flex min-w-0 shrink-[999] items-center gap-1.5 sm:shrink-0", className)}>
      <Link className="truncate text-muted-foreground transition-colors hover:text-foreground" {...props} />
      <ChevronRightIcon className="size-3.5 shrink-0 text-faint" />
    </li>
  );
}

export function BreadcrumbPage({ heading, children }: { /** It is the page's `h1` as well. */ heading?: boolean; children: string }) {
  const Name = heading ? "h1" : "span";
  return (
    <li className="min-w-0" aria-current="page">
      <Name className="block truncate text-sm font-medium" title={children}>
        {children}
      </Name>
    </li>
  );
}
