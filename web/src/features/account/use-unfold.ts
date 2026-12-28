import { useCallback, useEffect, useRef, useState } from "react";

/** A form that takes the place of the button that opens it. The focus goes along, there and back. */
export function useUnfold() {
  const [open, setOpen] = useState(false);
  const place = useRef<HTMLDivElement>(null);
  const turned = useRef(false);
  useEffect(() => {
    if (turned.current) place.current?.querySelector<HTMLElement>(open ? "input:not([tabindex='-1'])" : "button")?.focus();
  }, [open]);
  const turn = useCallback((to: boolean) => {
    turned.current = true;
    setOpen(to);
  }, []);
  return { open, place, turn };
}
