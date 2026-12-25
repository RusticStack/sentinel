"use client";
import { Button } from "@/ui/button";
import { Notice } from "@/ui/notice";

export default function ErrorPage({ error, reset }: { error: Error & { digest?: string }; reset: () => void }) {
  return (
    <Notice
      title="This page broke"
      action={
        <Button look="primary" onClick={reset}>
          Try again
        </Button>
      }
    >
      <p>Something in the interface failed while showing it. Your runs are not affected.</p>
      {error.digest ? (
        <p>
          The web server's log has the details under <code className="font-mono text-ink">{error.digest}</code>.
        </p>
      ) : null}
    </Notice>
  );
}
