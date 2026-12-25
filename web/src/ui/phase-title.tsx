"use client";
import { useEffect, useRef } from "react";

/**
 * The heading of a page that moves on without loading another. When it changes it takes focus, so the change is heard
 * and the keyboard goes on from there.
 */
export function PhaseTitle({ children, className = "mt-6" }: { children: string; className?: string }) {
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
    <h1 ref={heading} tabIndex={-1} className={`text-title outline-none ${className}`}>
      {children}
    </h1>
  );
}
