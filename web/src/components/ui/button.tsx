import { cva, type VariantProps } from "class-variance-authority";
import type { ComponentProps } from "react";

/** For a `<Link>` that looks like a button too: `className={buttonVariants({ variant: "primary" })}`. */
export const buttonVariants = cva(
  "inline-flex shrink-0 items-center justify-center gap-1.5 rounded-md font-medium whitespace-nowrap no-underline transition-colors select-none disabled:opacity-50 aria-disabled:opacity-50",
  {
    variants: {
      variant: {
        /** The one step most people take next: one in a view. */
        primary: "bg-primary text-primary-foreground hover:bg-primary/88",
        secondary: "bg-secondary text-secondary-foreground hover:bg-[color-mix(in_oklab,var(--secondary),var(--foreground)_6%)]",
        ghost: "text-muted-foreground hover:bg-accent hover:text-foreground aria-expanded:bg-accent aria-expanded:text-foreground",
        /** Does what cannot be undone. */
        danger: "bg-fail text-on-fail hover:bg-fail/88",
        /** Leads to the question before it. */
        "danger-quiet": "bg-fail-tint text-fail hover:bg-[color-mix(in_oklab,var(--fail-tint),var(--foreground)_6%)]",
      },
      size: {
        sm: "h-7 px-2.5 pointer-coarse:h-10 pointer-coarse:px-3",
        md: "h-8 px-3 pointer-coarse:h-10",
        lg: "h-10 px-4",
        "icon-sm": "size-7 pointer-coarse:size-10",
        icon: "size-8 pointer-coarse:size-10",
      },
    },
    defaultVariants: { variant: "secondary", size: "md" },
  },
);

/** A native button. It costs a page no script by itself, and a trigger of an overlay takes it as `render={<Button />}`. */
export function Button({ variant, size, className, type = "button", ...props }: ComponentProps<"button"> & VariantProps<typeof buttonVariants>) {
  return <button data-slot="button" type={type} className={buttonVariants({ variant, size, className })} {...props} />;
}
