import type { Member } from "@/api/administration.ts";
import { memberName } from "./words.ts";

/** People by their ID, as far as the list knows them; the rest are shown by the ID. */
export const memberNames = (members: Member[]) => new Map(members.map((member) => [member.user, memberName(member)]));
