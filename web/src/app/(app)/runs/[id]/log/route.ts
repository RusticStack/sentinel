import type { NextRequest } from "next/server";
import type { Run } from "@/api/types";
import { runText } from "@/features/logs/run-text";
import { reader } from "@/server/controller";

/** The logs of all jobs of a run as one file. The reader's pace is the pace of reading. */
export async function GET(_: NextRequest, { params }: RouteContext<"/runs/[id]/log">) {
  const { id } = await params;
  if (!/^run_[0-9a-f-]{36}$/.test(id)) return new Response("Not found", { status: 404 });
  const read = await reader();
  const run = await read<Run>(`/api/v1/runs/${id}`);
  if (!run.ok) return new Response(run.error.message, { status: run.error.status || 502 });
  const text = runText(run.value, read);
  const encoder = new TextEncoder();
  const body = new ReadableStream<Uint8Array>({
    async pull(controller) {
      // A failed read throws, which cuts the file off rather than ending it.
      const { value, done } = await text.next();
      if (done) controller.close();
      else controller.enqueue(encoder.encode(value));
    },
    cancel: () => void text.return(undefined),
  });
  const name = `${run.value.repository.name.replace(/[^\w.-]/g, "-")}-${run.value.number}.log`;
  return new Response(body, { headers: { "content-type": "text/plain; charset=utf-8", "content-disposition": `attachment; filename="${name}"`, "x-content-type-options": "nosniff", "cache-control": "private, no-store" } });
}
