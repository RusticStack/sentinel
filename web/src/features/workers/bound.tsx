"use client";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { later } from "@/lib/later";
import type { Bound } from "./bound-dialog";

const load = () => import("./bound-dialog");
const BoundDialog = later(load);

/** Opens the change of what one repository may hold of each worker. In a table the value itself is the button. */
export function BoundButton({ value, ...props }: Bound & { value?: string }) {
  const [open, setOpen] = useState(false);
  const opener = { size: "sm", "aria-haspopup": "dialog", onPointerEnter: load, onFocus: load, onClick: () => setOpen(true) } as const;
  return (
    <>
      {value ? (
        <Button {...opener} variant="ghost" className="-my-1 -ml-2.5 align-middle">
          {value}
          <span className="sr-only">: change what one repository may use of {props.name}</span>
        </Button>
      ) : (
        <Button {...opener}>
          Change<span className="sr-only"> what {props.name} may use</span>
        </Button>
      )}
      {open ? <BoundDialog {...props} onClose={() => setOpen(false)} /> : null}
    </>
  );
}
