"use client";
import { useState } from "react";

/**
 * Lets the browser draw the page before its script runs. With the script in its cache a browser runs all of it first,
 * and the page, which came whole, stands 30 ms later. Next runs the scripts in `__next_s` one after the other before it
 * starts, which is how `next/script` has a script run early; this list ends with the first frame instead. Nobody draws
 * a tab in the background, so that one does not wait, and no page waits longer than 200 ms.
 */
const HOLD = `(self.__next_s=[["",{children:""}]]).reduce=()=>new Promise(go=>{if(document.hidden)return go();requestAnimationFrame(()=>setTimeout(go));setTimeout(go,200)})`;

export function FirstPaint({ nonce }: { nonce: string | undefined }) {
  // As for `StyleNonce`: a refresh would bring another one.
  const [first] = useState(nonce);
  return <script nonce={first} suppressHydrationWarning dangerouslySetInnerHTML={{ __html: HOLD }} />;
}
