import type { Route } from "next";
import { buttonVariants } from "@/components/ui/button";
import { ArrowLeftIcon, ArrowRightIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";

const look = buttonVariants({ variant: "secondary", size: "sm" });

/** From one page of a list that grows at its start to the next. */
export function Pager({ newest, older }: { /** Null on the first page. */ newest: Route | null; /** Null on the last. */ older: Route | null }) {
  if (!newest && !older) return null;
  return (
    <nav aria-label="Pages of the list" className="flex flex-wrap items-center gap-2 px-(--gutter) py-3">
      {newest ? (
        <Link href={newest} className={look}>
          <ArrowLeftIcon />
          Newest
        </Link>
      ) : null}
      {older ? (
        <Link href={older} className={look}>
          Older
          <ArrowRightIcon />
        </Link>
      ) : (
        <span className="ml-1 text-muted-foreground">These are the oldest.</span>
      )}
    </nav>
  );
}

/** The `before` of an address, when it is one. */
export const beforeOf = (raw: string | string[] | undefined) => (typeof raw === "string" && /^[1-9]\d{0,18}$/.test(raw) ? raw : null);
