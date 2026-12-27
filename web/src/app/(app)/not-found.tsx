import type { Metadata } from "next";
import { Bare } from "@/components/page/bare";
import { buttonVariants } from "@/components/ui/button";

export const metadata: Metadata = { title: "Not found" };

/** For what is gone and for what the reader may not see, which are not told apart. */
export default function NotFound() {
  return (
    <Bare
      title="There is no such page, or you may not see it"
      action={
        <a href="/" className={buttonVariants({ variant: "primary" })}>
          Go to the overview
        </a>
      }
    >
      The address may be mistyped, what it named may have been removed, or your account may have no access to it.
    </Bare>
  );
}
