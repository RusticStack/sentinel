import type { Route } from "next";
import { Link } from "@/ui/link";

/** From one page of a list that grows at its start to the next. */
export function Pager({ newest, older }: { /** Null on the first page. */ newest: Route | null; /** Null on the last. */ older: Route | null }) {
  if (!newest && !older) return null;
  return (
    <p className="mt-4 flex gap-4">
      {newest ? (
        <Link href={newest} className="underline">
          Newest
        </Link>
      ) : null}
      {older ? (
        <Link href={older} className="underline">
          Older
        </Link>
      ) : (
        "These are the oldest."
      )}
    </p>
  );
}

export const beforeOf = (raw: string | string[] | undefined) => (typeof raw === "string" && /^[1-9]\d{0,18}$/.test(raw) ? raw : null);
