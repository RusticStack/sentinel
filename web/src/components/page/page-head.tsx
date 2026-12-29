import type { ReactNode } from "react";

/** The page's heading, and under it what is the case. */
export function PageHead({ title, facts, actions, part }: { title: ReactNode; facts?: ReactNode; actions?: ReactNode; /** Of a page that has its heading already. */ part?: boolean }) {
  const Heading = part ? "h2" : "h1";
  return (
    <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-3 px-(--gutter) pt-5 pb-4">
      <div className="min-w-0">
        <Heading tabIndex={-1} className={part ? "text-base font-medium break-words" : "text-xl break-words"}>
          {title}
        </Heading>
        {facts ? <div className="mt-1 min-h-5 max-w-[72ch] text-muted-foreground">{facts}</div> : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}
