import type { ReactNode } from "react";

const TONES = { plain: "bg-surface", pass: "bg-pass-wash", warn: "bg-warn-wash", fail: "bg-fail-wash" };

/** A statement that stands out from the page. Pass `role` when it appears after the page did. */
export function Callout({
  tone = "plain",
  title,
  role,
  className = "",
  children,
}: {
  tone?: keyof typeof TONES;
  title?: string;
  role?: "status" | "alert";
  className?: string;
  children?: ReactNode;
}) {
  return (
    <div role={role} className={`space-y-2 rounded-panel px-4 py-3 ${TONES[tone]} ${className}`}>
      {title ? <p className="font-semibold">{title}</p> : null}
      {children}
    </div>
  );
}
