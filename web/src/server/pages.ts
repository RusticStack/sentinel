import "server-only";
import { type Loaded, loaded } from "@/api/loaded";
import { read } from "./controller";

/** Pages of 100 read for one list. */
const PAGES = 20;

/** The pages of a list as one. A page that fails makes all of it fail: part of a list would pass for all of it. */
export async function readAll<P extends { next?: string | null }, T>(path: string, pick: (page: P) => T[]): Promise<Loaded<T[]>> {
  const found: T[] = [];
  let after: string | null | undefined;
  for (let i = 0; i < PAGES; i++) {
    const page: Loaded<P> = await read<P>(`${path}${path.includes("?") ? "&" : "?"}limit=100${after ? `&after=${encodeURIComponent(after)}` : ""}`);
    if (!page.ok) return page;
    found.push(...pick(page.value));
    after = page.value.next;
    if (!after) break;
  }
  return loaded(found);
}
