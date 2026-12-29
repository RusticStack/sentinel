"use client";
import { type ComponentProps, useState } from "react";
import { Button } from "@/components/ui/button";
import { later } from "@/lib/later";

const load = () => import("./create-dialog");
const CreateDialog = later(load);

export function CreateOrganization({ size }: Pick<ComponentProps<typeof Button>, "size">) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button variant="primary" size={size} aria-haspopup="dialog" onPointerEnter={load} onFocus={load} onClick={() => setOpen(true)}>
        <span>
          Create<span className={size === "sm" ? "max-sm:sr-only" : ""}> an organization</span>
        </span>
      </Button>
      {open ? <CreateDialog onClose={() => setOpen(false)} /> : null}
    </>
  );
}
