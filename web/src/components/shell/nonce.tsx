"use client";
import { useState } from "react";

/**
 * Where UI SDK finds the nonce for the few style rules it adds. A page that is read again brings another one, and the
 * document's policy still asks for its first.
 */
export function Nonce({ value }: { value: string | undefined }) {
  const [first] = useState(value);
  // A browser hides the value from React, which would complain.
  return <meta property="csp-nonce" nonce={first} suppressHydrationWarning />;
}
