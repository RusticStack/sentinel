import type { ComponentProps } from "react";
import { Link } from "@/components/ui/link";

/** A way to another signed-out page, in the line under the form of `SignedOut`. */
export const HelpLink = ({ href, children }: Pick<ComponentProps<typeof Link>, "href" | "children">) => (
  <Link href={href} className="flex min-h-8 items-center transition-colors hover:text-foreground hover:underline">
    {children}
  </Link>
);
