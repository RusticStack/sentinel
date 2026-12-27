"use client";
import "./globals.css";

/** Replaces the whole document when even the layout failed, so it depends on nothing else. */
export default function GlobalError({ error }: { error: Error & { digest?: string } }) {
  return (
    <html lang="en">
      <body>
        <title>Sentinel is not working</title>
        <main className="mx-auto max-w-xl px-4 py-16">
          <h1 className="text-xl">The interface is not working</h1>
          <p className="mt-3 text-muted-foreground">Your runs are not affected. Reload the page; if that does not help, look in the web server's log.</p>
          {error.digest ? <p className="mt-3 font-mono">{error.digest}</p> : null}
          <a href="/" className="mt-6 inline-block underline">
            Reload from the start
          </a>
        </main>
      </body>
    </html>
  );
}
