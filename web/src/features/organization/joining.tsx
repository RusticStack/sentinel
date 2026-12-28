"use client";
import { lazy, Suspense, useState } from "react";
import type { Organization } from "@/api/administration";
import { Button } from "@/components/ui/button";

const load = () => import("./joining-dialog");
const JoiningDialog = lazy(load);

/** Where members come from, in one line above the list of them, with the way to change it. */
export function Joining({ slug, membership, connected, domains, platform }: { slug: string; membership: Organization["membership"]; /** To an organization on GitHub. */ connected: boolean; domains: string[]; platform: boolean }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="flex min-h-10 items-center gap-4 border-t px-(--gutter) py-1.5 text-muted-foreground">
      <p className="min-w-0 flex-1">
        {membership === "github" ? "Members and their roles come from the organization on GitHub." : "Administrators decide who is a member."}
        {membership === "app" && domains.length ? (
          <>
            {" "}
            Whoever confirms an address at <span className="font-medium text-foreground">{domains.join(", ")}</span> joins as a reader.
          </>
        ) : null}
      </p>
      <Button size="sm" variant="ghost" className="-mr-2.5" aria-haspopup="dialog" onPointerEnter={load} onFocus={load} onClick={() => setOpen(true)}>
        Change<span className="sr-only"> who may join</span>
      </Button>
      <Suspense fallback={null}>{open ? <JoiningDialog slug={slug} membership={membership} connected={connected} platform={platform} onClose={() => setOpen(false)} /> : null}</Suspense>
    </div>
  );
}
