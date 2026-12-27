"use client";
import "./globals.css";

/** Replaces the whole document when even the layout failed, so it depends on nothing but the style sheet. */
export default function GlobalError({ error }: { error: Error & { digest?: string } }) {
  return (
    <html lang="en">
      <body>
        <title>Sentinel is not working</title>
        <div className="min-h-dvh sm:bg-frame sm:px-4 sm:pt-[clamp(2rem,15vh,9rem)] sm:pb-10">
          <main className="mx-auto max-w-100 bg-background max-sm:min-h-dvh sm:overflow-hidden sm:rounded-lg sm:border">
            <p className="flex h-12 items-center border-b px-5 font-semibold">Sentinel</p>
            <div className="px-5 pt-5 pb-6">
              <h1 className="text-xl">The interface is not working</h1>
              <p className="mt-1 text-muted-foreground">Your runs are not affected. If starting again does not help, look in the web server's log.</p>
              {error.digest ? (
                <p className="mt-3 text-muted-foreground">
                  It has the details under <code className="font-mono text-xs text-foreground">{error.digest}</code>.
                </p>
              ) : null}
              <a href="/" className="mt-5 flex h-10 items-center justify-center rounded-md bg-primary font-medium text-primary-foreground">
                Start again
              </a>
            </div>
          </main>
        </div>
      </body>
    </html>
  );
}
