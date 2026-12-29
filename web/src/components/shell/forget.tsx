"use client";
import { useEffect } from "react";
import { remember, SCOPE_COOKIE } from "./cookies";

/** On the pages for somebody who is not signed in: whoever uses this browser next must not read the name of an organization in it. */
export function ForgetOrganization() {
  useEffect(() => remember(SCOPE_COOKIE, ""), []);
  return null;
}
