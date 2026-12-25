import type { Route } from "next";
import type { ReactNode } from "react";
import { Link } from "./link";

/** The frame of a page: where it is, what it is called, and what can be done to it as a whole. */
export function Page({ title, trail = [], action, children }: { title: ReactNode; /** The pages above this one. */ trail?: { label: string; href: Route }[]; action?: ReactNode; children: ReactNode }) {
  return (
    <main id="main" className="mx-auto max-w-page px-4 py-6 lg:px-6">
      {trail.length ? (
        <nav aria-label="Breadcrumb" className="mb-1 text-small text-quiet">
          {trail.map(({ label, href }) => (
            <span key={href}>
              <Link href={href} className="underline">
                {label}
              </Link>
              <span aria-hidden="true"> / </span>
            </span>
          ))}
        </nav>
      ) : null}
      <div className="flex min-h-8 flex-wrap items-center justify-between gap-x-6 gap-y-3">
        <h1 className="min-w-0 text-title break-words">{title}</h1>
        {action}
      </div>
      {children}
    </main>
  );
}

/** A part of a page under its own heading. */
export function Part({ title, lead, action, children }: { title: string; lead?: ReactNode; action?: ReactNode; children: ReactNode }) {
  const id = title.toLowerCase().replaceAll(/[^a-z0-9]+/g, "-");
  return (
    <section aria-labelledby={id} className="not-first:mt-9">
      <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2">
        <h2 id={id} className="text-lead">
          {title}
        </h2>
        {action}
      </div>
      {lead ? <div className="mt-1 max-w-prose space-y-2 text-quiet">{lead}</div> : null}
      <div className="mt-3">{children}</div>
    </section>
  );
}

export function Facts({ children }: { children: ReactNode }) {
  return <dl className="flex flex-wrap gap-x-10 gap-y-3">{children}</dl>;
}

export function Fact({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="text-small text-quiet">{label}</dt>
      <dd className="break-words">{children}</dd>
    </div>
  );
}

export const Nothing = ({ children }: { children: ReactNode }) => <p className="max-w-prose text-quiet">{children}</p>;
