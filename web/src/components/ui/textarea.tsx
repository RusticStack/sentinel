import type { ComponentProps } from "react";
import { cn } from "@/lib/utils";
import { fieldLook } from "./input";

/** Grows with its text. */
export function Textarea({ className, ...props }: ComponentProps<"textarea">) {
  return <textarea data-slot="textarea" className={cn(fieldLook, "field-sizing-content min-h-16 resize-y px-2.5 py-1.5", className)} {...props} />;
}
