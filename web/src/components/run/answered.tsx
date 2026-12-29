import type { Approval } from "@/api/types";
import { Ago } from "@/components/time/elapsed";

/** What became of a question that was answered, or that nobody answered. */
export function Answered({ approval }: { approval: Approval }) {
  const { state, ask, answered_ms, answered_by, reason } = approval;
  if (state !== "approved" && state !== "refused" && state !== "expired") return null;
  return (
    <p className="shrink-0 border-b px-(--gutter) py-2 text-xs text-muted-foreground [overflow-wrap:anywhere]">
      {ask}{" "}
      <span className="text-foreground">
        {state === "expired" ? "Nobody approved it in time" : `${state === "approved" ? "Approved" : "Refused"} by ${answered_by?.display_name ?? "somebody whose account is gone"}`}
      </span>
      {answered_ms === null ? null : <> <Ago ms={answered_ms} /></>}
      {reason ? `: ${reason}` : null}
    </p>
  );
}
