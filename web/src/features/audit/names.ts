import type { Member } from "@/api/administration.ts";

/** People by their ID, as far as the list knows them; the rest are shown by the ID. */
export const memberNames = (members: Member[]) => new Map(members.map(({ user, username, display_name }) => [user, username || display_name]));
