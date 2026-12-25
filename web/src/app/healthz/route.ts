/** For the container's health check: this process answers. The controller has its own check. */
export const dynamic = "force-dynamic";

export const GET = () => Response.json({ ok: true }, { headers: { "cache-control": "no-store" } });
