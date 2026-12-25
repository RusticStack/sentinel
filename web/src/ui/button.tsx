import type { ComponentProps, ReactNode } from "react";

type Look = "plain" | "primary" | "danger" | "quiet";

const LOOKS: Record<Look, string> = {
  plain: "hover:bg-surface",
  primary: "border-ink bg-ink text-on-ink hover:opacity-90",
  danger: "border-fail text-fail hover:bg-fail-wash",
  quiet: "border-transparent bg-transparent underline hover:bg-surface",
};

export const buttonLook = (look: Look = "plain", className = "") => `control ${LOOKS[look]} ${className}`;

/** `busy` keeps the button in place and focusable while its work runs, and ignores further presses. */
export function Button({
  look,
  busy = false,
  className,
  onClick,
  children,
  ...rest
}: ComponentProps<"button"> & { look?: Look; busy?: boolean; children: ReactNode }) {
  return (
    <button
      type="button"
      {...rest}
      aria-disabled={busy || undefined}
      className={buttonLook(look, `${busy ? "opacity-70" : ""} ${className ?? ""}`)}
      onClick={(event) => (busy ? event.preventDefault() : onClick?.(event))}
    >
      {children}
    </button>
  );
}
