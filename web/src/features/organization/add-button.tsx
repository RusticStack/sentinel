"use client";
import { lazy, Suspense, useState } from "react";
import { Button } from "@/components/ui/button";

const load = () => import("./add-people");
const AddPeopleDialog = lazy(load);

/** Leads to the question who and as what. */
export function AddPeople({ slug, invites }: { slug: string; invites: boolean }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button variant="primary" size="sm" aria-haspopup="dialog" onPointerEnter={load} onFocus={load} onClick={() => setOpen(true)}>
        Add people
      </Button>
      <Suspense fallback={null}>{open ? <AddPeopleDialog slug={slug} invites={invites} onClose={() => setOpen(false)} /> : null}</Suspense>
    </>
  );
}
