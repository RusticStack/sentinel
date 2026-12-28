"use client";
import { type ReactNode, useEffect, useRef } from "react";

/**
 * The heading of a page that moves on without loading another. When it changes it takes focus, so the change is heard
 * and the keyboard goes on from there.
 */
export function PhaseTitle({ children, className = "" }: { children: string; className?: string }) {
  const heading = useRef<HTMLHeadingElement>(null);
  const shown = useRef(children);
  useEffect(() => {
    if (shown.current === children) return;
    shown.current = children;
    document.title = `${children} | Sentinel`;
    window.scrollTo(0, 0);
    heading.current?.focus({ preventScroll: true });
  }, [children]);
  return (
    <h1 ref={heading} tabIndex={-1} className={`text-xl wrap-anywhere outline-none ${className}`}>
      {children}
    </h1>
  );
}

/** One state of such a page: what is the case, and what to do about it. */
export function Phase({ title, lead, children }: { title: string; lead?: ReactNode; children?: ReactNode }) {
  return (
    <>
      <PhaseTitle>{title}</PhaseTitle>
      {lead ? <div className="mt-1 text-muted-foreground">{lead}</div> : null}
      {children ? <div className="mt-5 flex flex-col gap-4">{children}</div> : null}
    </>
  );
}

/** What a form asks and why, close under the heading. */
export const Lead = ({ children }: { children: ReactNode }) => <p className="-mt-4 text-muted-foreground">{children}</p>;

/** Text that waits for the browser, which alone has what the address brought. */
export const Reading = ({ children }: { children: string }) => (
  <p role="status" className="text-muted-foreground">
    {children}
  </p>
);
