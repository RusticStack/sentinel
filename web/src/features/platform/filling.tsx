import type { PlatformStorage } from "@/api/administration";
import { TriangleAlertIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { DAY } from "@/lib/amounts";
import { bytes, count } from "@/lib/format";
import { platformHref } from "@/lib/places";

/** A disk that is full within this is warned about, by mail too. */
const NEAR = 7 * DAY;

const left = (ms: number) => (ms < DAY ? "within a day" : `in ${count(Math.floor(ms / DAY), "day")}`);

/** On the disk's own page, for as long as there is time. */
export const fillsLater = ({ forecast }: PlatformStorage, now: number) => (forecast && forecast.full_ms - now >= NEAR ? ` At the present rate it is full ${left(forecast.full_ms - now)}.` : "");

/** Says in time that the controller's disk will be full. `here`: on the page that shows what to do. */
export function Filling({ storage: { forecast, admission_open }, now, here }: { storage: PlatformStorage; now: number; here?: boolean }) {
  // Once it is full, that is what the page says.
  if (!forecast || admission_open === false || forecast.full_ms - now >= NEAR) return null;
  return (
    <div role="note" className="flex items-start gap-2.5 border-t bg-warn-tint px-(--gutter) py-3">
      <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warn" />
      <div className="max-w-[72ch]">
        <p className="font-medium">The controller&apos;s disk is full {left(forecast.full_ms - now)} at the present rate</p>
        <p className="text-muted-foreground">
          {bytes(forecast.bytes_per_day)} more are used each day. New jobs, uploads and artifacts then wait.{" "}
          {here ? (
            "Open an organization below to delete its old logs or artifacts, or keep them for a shorter time."
          ) : (
            <Link href={platformHref("storage")} className="text-foreground underline">
              See what takes the space
            </Link>
          )}
        </p>
      </div>
    </div>
  );
}
