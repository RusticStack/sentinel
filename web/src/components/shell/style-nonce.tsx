"use client";
import { useState } from "react";

/**
 * The nonce that UI SDK reads for the few style rules it adds, often as late as the first dialog. It stays the one this
 * document came with: a refresh renders the layout with the nonce of a new request, which the document's policy refuses.
 */
export function StyleNonce({ nonce }: { nonce: string | undefined }) {
  const [first] = useState(nonce);
  // A browser hides the value from React, which would complain.
  return <meta property="csp-nonce" nonce={first} suppressHydrationWarning />;
}
