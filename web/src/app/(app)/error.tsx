"use client";
import { Bare } from "@/components/page/bare";
import { Button } from "@/components/ui/button";

export default function ErrorPage({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return (
    <Bare
      title="This page could not be made"
      action={
        <Button variant="primary" onClick={reset}>
          Try again
        </Button>
      }
    >
      Something in the interface failed while making it. Your runs are not affected.
      {error.digest ? (
        <>
          {" "}
          The web server's log has the details under <code className="font-mono text-xs text-foreground">{error.digest}</code>.
        </>
      ) : null}
    </Bare>
  );
}
