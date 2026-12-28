"use client";
import { Kbd } from "@/components/ui/kbd";
import { Tooltip, TooltipContent } from "@/components/ui/tooltip";

export default function Tips({ at, onClose }: { at: HTMLElement; onClose: () => void }) {
  const { tip, tipKey } = at.dataset;
  return (
    <Tooltip key={tip} open onOpenChange={(open) => open || onClose()}>
      {/* The control's own name says the same. */}
      <TooltipContent anchor={at} side={at.closest(".sidebar") ? "right" : "bottom"} aria-hidden="true">
        {tip}
        {tipKey ? <Kbd>{tipKey}</Kbd> : null}
      </TooltipContent>
    </Tooltip>
  );
}
