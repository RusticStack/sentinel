import type { ReactNode } from "react";
import { TriangleAlertIcon } from "@/components/ui/icons";
import type { tooSmall } from "./usual-job";

export function Note({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="flex items-start gap-2.5 border-t bg-warn-tint px-(--gutter) py-3">
      <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warn" />
      <div className="min-w-0 max-w-[72ch]">
        <p className="font-medium">{title}</p>
        <div className="text-muted-foreground">{children}</div>
      </div>
    </div>
  );
}

/** Without this a job waits for ever, and nobody sees why before they look into the queue. */
export const SmallNote = ({ of: { says, resources } }: { of: NonNullable<ReturnType<typeof tooSmall>> }) => (
  <Note title="Jobs that name no resources do not fit here">
    {says} They wait for a larger worker. A job runs here when its pipeline asks for no more than <code className="font-mono text-xs whitespace-nowrap text-foreground">{resources}</code>.
  </Note>
);
