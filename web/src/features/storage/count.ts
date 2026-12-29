import type { CleanupPreview } from "@/api/administration";
import { get } from "@/api/browser";
import type { Loaded } from "@/api/loaded";

/** Asks what would be deleted. The controller counts once at a time for each organization, so it may have to wait its turn. */
export async function countGoes(path: string, signal: AbortSignal): Promise<Loaded<CleanupPreview>> {
  for (;;) {
    const found = await get<CleanupPreview>(path, signal);
    if (found.ok || found.error.status !== 429) return found;
    await new Promise((go) => setTimeout(go, found.error.retry_after_ms ?? 2000));
    signal.throwIfAborted();
  }
}
