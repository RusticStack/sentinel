import type { ReactNode } from "react";

/** Opens another site beside this page. Plain text where there is no address. */
export const Outside = ({ href, children }: { href: string | undefined; children: ReactNode }) =>
  href ? (
    <a href={href} target="_blank" rel="noreferrer" title={`Open on ${new URL(href).host}`} className="underline decoration-line-strong underline-offset-3 hover:text-foreground hover:decoration-current">
      {children}
    </a>
  ) : (
    children
  );
