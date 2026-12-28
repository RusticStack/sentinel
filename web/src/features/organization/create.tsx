"use client";
import { type ComponentProps, lazy, Suspense, useState } from "react";
import { Button } from "@/components/ui/button";

const load = () => import("./create-dialog");
const CreateDialog = lazy(load);

export function CreateOrganization({ size }: Pick<ComponentProps<typeof Button>, "size">) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button variant="primary" size={size} aria-haspopup="dialog" onPointerEnter={load} onFocus={load} onClick={() => setOpen(true)}>
        <span>
          Create<span className={size === "sm" ? "max-sm:sr-only" : ""}> an organization</span>
        </span>
      </Button>
      <Suspense fallback={null}>{open ? <CreateDialog onClose={() => setOpen(false)} /> : null}</Suspense>
    </>
  );
}
