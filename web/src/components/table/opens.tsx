import type { ComponentProps } from "react";
import { Link } from "@/components/ui/link";
import { cn } from "@/lib/utils";

/** For a row that opens a page wherever it is pressed: it bounds the link, and its other links and buttons lie above that. */
export const OPENS = "relative has-[[data-opens]:focus-visible]:bg-muted [&_:is(a,button):not([data-opens])]:relative [&_:is(a,button):not([data-opens])]:z-1";

/** The one link of such a row. It must not be positioned itself: its area is the row's. */
export const RowLink = ({ className, ...props }: ComponentProps<typeof Link>) => <Link data-opens="" className={cn("after:absolute after:inset-0 after:content-['']", className)} {...props} />;
