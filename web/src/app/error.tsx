"use client";
import { SignedOut } from "@/components/page/signed-out";
import { Button } from "@/components/ui/button";

/** For a page outside the frame, and for the frame itself. */
export default function ErrorPage({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return (
    <SignedOut title="This page could not be made" lead="Something in the interface failed. Your runs are not affected.">
      {error.digest ? (
        <p className="mb-5 text-muted-foreground">
          The web server's log has the details under <code className="font-mono text-xs text-foreground">{error.digest}</code>.
        </p>
      ) : null}
      <Button variant="primary" size="lg" className="w-full" onClick={reset}>
        Try again
      </Button>
    </SignedOut>
  );
}
