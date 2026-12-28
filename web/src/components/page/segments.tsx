import type { Route } from "next";
import { Link } from "@/components/ui/link";

export interface Segment {
  label: string;
  href: Route;
  count?: number;
  current: boolean;
}

/** The ways to narrow a list. They are links, so each view has an address. */
export function Segments({ label, segments, className = "" }: { label: string; segments: Segment[]; className?: string }) {
  return (
    <nav aria-label={label} className={`flex h-8 max-w-full overflow-x-auto rounded-md bg-secondary p-0.5 [scrollbar-width:none] pointer-coarse:h-10 ${className}`}>
      {segments.map((segment) => (
        <Link
          key={segment.label}
          href={segment.href}
          replace
          scroll={false}
          aria-current={segment.current ? "true" : undefined}
          className="flex shrink-0 items-center gap-1.5 rounded-[0.25rem] px-2.5 text-muted-foreground transition-colors -outline-offset-2! hover:text-foreground aria-[current]:bg-background aria-[current]:font-medium aria-[current]:text-foreground"
        >
          {segment.label}
          {segment.count === undefined ? null : <span className="text-xs font-normal text-faint">{segment.count}</span>}
        </Link>
      ))}
    </nav>
  );
}
