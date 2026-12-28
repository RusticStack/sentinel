import type { ReactNode } from "react";
import { InfoIcon, TriangleAlertIcon } from "@/components/ui/icons";

/** What brought the reader to a signed-out page: a line between its head and its form. */
export function Note({ warn, children }: { warn?: boolean; children: ReactNode }) {
  const Icon = warn ? TriangleAlertIcon : InfoIcon;
  return (
    <div role="status" className={`flex items-start gap-2.5 border-b px-(--gutter) py-3 text-muted-foreground ${warn ? "bg-warn-tint" : "bg-well"}`}>
      <Icon className={`mt-0.5 size-4 shrink-0 ${warn ? "text-warn" : "text-faint"}`} />
      <p className="min-w-0">{children}</p>
    </div>
  );
}
