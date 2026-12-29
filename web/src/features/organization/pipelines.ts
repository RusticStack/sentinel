import { useEffect, useRef, useState } from "react";
import { get } from "@/api/browser";
import type { PipelineState } from "@/api/sources";

/** `unread`: the Git server or the controller did not say. */
export type Found = PipelineState["state"] | "unread";

/** Each is read from its Git server, and an organization has few places for that, which others need too. */
const AT_ONCE = 2;
const TRIES = 5;
const AGAIN_MS = 2_000;

/** Whether the default branch of each has a pipeline, as the answers come. Only administrators are told. */
export function usePipelines(slug: string, names: string[]): ReadonlyMap<string, Found> {
  const [found, setFound] = useState<ReadonlyMap<string, Found>>(new Map());
  const known = useRef(found);
  const key = names.join("/");
  useEffect(() => {
    const stop = new AbortController();
    const waiting = key.split("/").filter((name) => name && !known.current.has(name));
    const ask = async (name: string): Promise<Found> => {
      for (let i = 0; i < TRIES; i++) {
        const answer = await get<PipelineState>(`/api/v1/tenants/${encodeURIComponent(slug)}/repos/${encodeURIComponent(name)}/pipeline`, stop.signal);
        if (answer.ok) return answer.value.state;
        if (answer.error.status !== 429) break;
        await new Promise((resolve) => setTimeout(resolve, AGAIN_MS));
        stop.signal.throwIfAborted();
      }
      return "unread";
    };
    const work = async () => {
      for (let name = waiting.shift(); name; name = waiting.shift()) {
        const is = await ask(name);
        known.current = new Map(known.current).set(name, is);
        setFound(known.current);
      }
    };
    for (let i = 0; i < AT_ONCE; i++) work().catch(() => {});
    return () => stop.abort();
  }, [slug, key]);
  return found;
}
