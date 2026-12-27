import { cn } from "@/lib/utils";
import { place } from "./axis";

const MOST = 64;

/** A machine's cores, one tick each up to 64 and a bar above. `busy` may exceed `cores` after its limit was lowered. */
export function CoreTicks({ cores, busy, state = "online", solid, className }: { cores: number; busy: number; state?: "online" | "draining" | "offline"; /** A bar for few cores too, where they stand beside machines with many on one scale. */ solid?: boolean; className?: string }) {
  const used = state === "draining" ? "bg-trace" : "bg-live";
  if (solid || cores > MOST) {
    return (
      <span aria-hidden="true" className={cn("relative block h-2.5 w-full overflow-hidden rounded-[1px]", state === "offline" ? "border border-trace-dim" : "bg-trace-dim", className)}>
        <span className={cn("absolute inset-y-0 left-0", used)} style={{ width: place(busy, cores) }} />
      </span>
    );
  }
  return (
    <span aria-hidden="true" className={cn("flex h-2.5 gap-px", className)}>
      {Array.from({ length: Math.max(cores, Math.ceil(busy)) }, (_, i) => (
        <span key={i} className={cn("h-full max-w-2 min-w-px flex-1 rounded-[1px]", state === "offline" ? "border border-trace-dim" : i >= cores ? "bg-warn" : i < busy ? used : "bg-trace-dim")} />
      ))}
    </span>
  );
}
