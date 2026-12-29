import { get } from "./browser";
import { type Loaded, loaded } from "./loaded";

/** Pages of 100 read for one list. */
const PAGES = 20;

/** Every page of a list, in the browser. */
export async function every<P extends { next: string | null }>(path: string, signal: AbortSignal, take: (page: P) => void): Promise<Loaded<true>> {
  let after: string | null = null;
  for (let i = 0; i < PAGES; i++) {
    const page: Loaded<P> = await get<P>(`${path}${after ? `?after=${encodeURIComponent(after)}` : ""}`, signal);
    if (!page.ok) return page;
    take(page.value);
    after = page.value.next;
    if (!after) break;
  }
  return loaded(true);
}
