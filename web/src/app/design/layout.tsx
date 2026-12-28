import { notFound } from "next/navigation";
import type { ReactNode } from "react";

/** Every part on one page, for building it. In development only. */
export default function DesignLayout({ children }: { children: ReactNode }) {
  if (process.env.NODE_ENV !== "development") notFound();
  return <main className="mx-auto flex max-w-5xl flex-col gap-8 p-(--gutter)">{children}</main>;
}
