import type { NextRequest } from "next/server";
import type { LogPage } from "@/api/types";
import { goneWords } from "@/features/logs/gone";
import { reader } from "@/server/controller";

const FRAMES = 500;

/** The whole stored log as the job wrote it, to save, or with `?raw` to read in the browser. One page is held at a time, and the reader's pace is the pace of reading. */
export async function GET(request: NextRequest, { params }: RouteContext<"/runs/[id]/attempts/[attempt]/log">) {
  const { attempt } = await params;
  if (!/^att_[0-9a-f-]{36}$/.test(attempt)) return new Response("Not found", { status: 404 });
  const read = await reader();
  const pageAt = (after: number) => read<LogPage>(`/api/v1/attempts/${attempt}/logs?after=${after}&limit=${FRAMES}`);
  const first = await pageAt(0);
  if (!first.ok) return new Response(first.error.message, { status: first.error.status || 502 });
  const { expired_ms, deleted_by } = first.value;
  if (expired_ms !== undefined) return new Response(`This log was deleted. ${goneWords({ expired_ms, deleted_by })}`, { status: 410 });
  let page: LogPage | null = first.value;
  const encoder = new TextEncoder();
  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      if (!page) return controller.close();
      const { frames, next_after } = page;
      page = null;
      if (next_after !== null) {
        const next = await pageAt(next_after);
        // Cut off rather than ended: half a log must not pass for a whole one.
        if (!next.ok) return controller.error(new Error(next.error.message));
        page = next.value;
      }
      controller.enqueue(encoder.encode(frames.map(({ text }) => text).join("")));
    },
  });
  return new Response(body, { headers: { "content-type": "text/plain; charset=utf-8", "content-disposition": `${request.nextUrl.searchParams.has("raw") ? "inline" : "attachment"}; filename="${attempt}.log"`, "x-content-type-options": "nosniff", "cache-control": "private, no-store" } });
}
