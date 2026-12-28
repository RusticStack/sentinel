import type { ReactNode } from "react";
import { SearchButton, SidebarToggle } from "@/components/shell/toggle";

/** The place of a page that is not there, inside the frame. It has no trail, whose links would cost every page their script. */
export function Bare({ title, action, children }: { title: string; action: ReactNode; children: ReactNode }) {
  return (
    <>
      <header className="flex h-12 shrink-0 items-center justify-between border-b pr-2 pl-2 md:pl-3">
        <SidebarToggle />
        <SearchButton />
      </header>
      <div className="flex max-w-[72ch] flex-col items-start gap-5 px-(--gutter) py-10">
        <div>
          <h1 className="text-xl">{title}</h1>
          <p className="mt-1 text-muted-foreground">{children}</p>
        </div>
        {action}
      </div>
    </>
  );
}
