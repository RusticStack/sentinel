import type { Metadata } from "next";
import { SignedOut } from "@/components/page/signed-out";
import { buttonVariants } from "@/components/ui/button";

export const metadata: Metadata = { title: "Not found" };

/** Its script goes to every page there is, so it links without Next's: this address is left as a whole document. */
export default function NotFound() {
  return (
    <SignedOut title="There is no such page" lead="The address may be mistyped, or what it named is gone.">
      <a href="/" className={buttonVariants({ variant: "primary", size: "lg", className: "w-full" })}>
        Go to the overview
      </a>
    </SignedOut>
  );
}
