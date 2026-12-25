import type { Metadata } from "next";
import { redirect } from "next/navigation";
import type { Health } from "@/api/types";
import { sameOriginPath } from "@/lib/path";
import { read } from "@/server/controller";
import { Problem } from "@/ui/load";
import { SignIn } from "./sign-in";

export const metadata: Metadata = { title: "Sign in" };

const REASONS: Record<string, string> = {
  "signed-out": "You are signed out.",
  ended: "Your session has ended. Sign in to go on.",
};

export default async function LoginPage({ searchParams }: PageProps<"/login">) {
  const { next, reason } = await searchParams;
  const [me, health] = await Promise.all([read("/api/v1/me"), read<Health>("/api/v1/health")]);
  const destination = sameOriginPath(next);
  if (me.ok) redirect(destination as "/");
  const said = typeof reason === "string" ? REASONS[reason] : undefined;
  return (
    <main id="main" className="mx-auto max-w-sm px-4 py-[clamp(2rem,12vh,8rem)]">
      <p className="flex items-center gap-2 font-bold">
        <svg viewBox="0 0 32 32" className="size-6" fill="currentColor" fillRule="evenodd" aria-hidden="true">
          <path d="M16 2a14 14 0 1 0 0 28 14 14 0 0 0 0-28Zm0 4a10 10 0 1 1 0 20 10 10 0 0 1 0-20Zm0 4a6 6 0 0 1 0 12Z" />
        </svg>
        Sentinel
      </p>
      <h1 className="mt-6 text-title">Sign in</h1>
      {said ? (
        <p role="status" className="mt-3 rounded-panel bg-surface px-3 py-2">
          {said}
        </p>
      ) : null}
      <div className="mt-6">
        {health.ok ? (
          <SignIn next={destination} github={health.value.github_sign_in} />
        ) : (
          <Problem fault={health.error} what="the sign-in options" />
        )}
      </div>
    </main>
  );
}
