"use client";
import { lazy, Suspense, useState } from "react";
import type { Role } from "@/api/administration";
import { Button } from "@/components/ui/button";

const load = () => import("./add-people");
const AddPeopleDialog = lazy(load);
const GiveRepositories = lazy(() => import("./give-repositories"));

/** Leads to the question who and as what. */
export function AddPeople({ slug, invites }: { slug: string; invites: boolean }) {
  const [open, setOpen] = useState(false);
  const [added, setAdded] = useState<{ user: string; role: Role } | null>(null);
  return (
    <>
      <Button variant="primary" size="sm" aria-haspopup="dialog" onPointerEnter={load} onFocus={load} onClick={() => setOpen(true)}>
        Add people
      </Button>
      <Suspense fallback={null}>
        {open ? <AddPeopleDialog slug={slug} invites={invites} onClose={() => setOpen(false)} onAdded={(user, role) => (setOpen(false), setAdded({ user, role }))} /> : null}
        {added ? <GiveRepositories slug={slug} {...added} name="the new member" onClose={() => setAdded(null)} /> : null}
      </Suspense>
    </>
  );
}
