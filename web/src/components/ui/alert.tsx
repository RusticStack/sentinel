import { cva, type VariantProps } from "class-variance-authority";
import type { ComponentProps } from "react";
import { CircleCheckIcon, InfoIcon, OctagonXIcon, TriangleAlertIcon } from "./icons";

const alertVariants = cva("flex items-start gap-2.5 rounded-md border bg-card px-3 py-2.5 text-sm", {
  variants: {
    variant: {
      info: "*:[svg]:text-muted-foreground",
      pass: "*:[svg]:text-pass",
      warn: "*:[svg]:text-warn",
      fail: "border-fail-line *:[svg]:text-fail",
    },
  },
  defaultVariants: { variant: "info" },
});
const ICONS = { info: InfoIcon, pass: CircleCheckIcon, warn: TriangleAlertIcon, fail: OctagonXIcon };

/** Something to know about the place it stands in. Give it `role="alert"` where it appears because of what was just done. */
export function Alert({ variant, className, children, ...props }: ComponentProps<"div"> & VariantProps<typeof alertVariants>) {
  const Icon = ICONS[variant ?? "info"];
  return (
    <div data-slot="alert" className={alertVariants({ variant, className })} {...props}>
      <Icon className="mt-0.5 size-4" />
      <div className="min-w-0 flex-1">{children}</div>
    </div>
  );
}

export const AlertTitle = ({ children }: { children: string }) => <p className="font-medium">{children}</p>;
export const AlertDescription = (props: ComponentProps<"div">) => <div data-slot="alert-description" className="text-muted-foreground" {...props} />;
