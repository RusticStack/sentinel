import type { Me } from "@/api/types.ts";

/** What the controller calls an account that has only an email address. It says nothing to anybody. */
const MADE_UP = /^user-[0-9a-f]{12}$/;

export const chosenName = ({ username }: Pick<Me, "username">) => (username && !MADE_UP.test(username) ? username : null);
/** What the account signs in with, for a password manager. */
export const signInName = (me: Pick<Me, "username" | "email">) => chosenName(me) ?? me.email ?? me.username ?? "";
