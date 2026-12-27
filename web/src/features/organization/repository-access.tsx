"use client";
import { lazy, Suspense, useState } from "react";
import type { Member } from "@/api/administration";
import { Button } from "@/components/ui/button";

const load = () => import("./repository-access-dialog");
const AccessDialog = lazy(load);

/** Leads to the question who, and what they may do. */
export function GiveAccess(props: { slug: string; repository: string; members: Member[]; complete: boolean }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button size="sm" aria-haspopup="dialog" onPointerEnter={load} onFocus={load} onClick={() => setOpen(true)}>
        Set access
      </Button>
      <Suspense fallback={null}>{open ? <AccessDialog {...props} onClose={() => setOpen(false)} /> : null}</Suspense>
    </>
  );
}
