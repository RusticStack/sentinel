import { cookies } from "next/headers";
import { Link } from "@/ui/link";
import type { ReactNode } from "react";
import { required, session } from "@/server/controller";
import { Problem } from "@/ui/load";
import { MainNav, Menu } from "@/ui/menu";
import { Shortcuts } from "@/ui/shortcuts";
import { StepUp } from "@/ui/step-up";
import { THEME_COOKIE, themeOf } from "@/ui/theme";
import { Toaster } from "@/ui/toast";

export default async function AppLayout({ children }: { children: ReactNode }) {
  const [current, jar] = await Promise.all([session().then(required), cookies()]);
  const admin = current.ok && current.value.me.super_admin;
  return (
    <>
      <a
        href="#main"
        className="absolute left-2 z-30 -translate-y-20 rounded-control bg-ink px-3 py-2 text-on-ink focus:top-2 focus:translate-y-0"
      >
        Skip to content
      </a>
      <header className="sticky top-0 z-10 border-b border-line bg-ground">
        <div className="mx-auto flex h-12 max-w-page items-center gap-2 px-4 lg:px-6">
          <Link href="/" className="mr-3 flex min-h-8 items-center gap-2 font-bold">
            <svg viewBox="0 0 32 32" className="size-5" fill="currentColor" fillRule="evenodd" aria-hidden="true">
              <path d="M16 2a14 14 0 1 0 0 28 14 14 0 0 0 0-28Zm0 4a10 10 0 1 1 0 20 10 10 0 0 1 0-20Zm0 4a6 6 0 0 1 0 12Z" />
            </svg>
            Sentinel
          </Link>
          <MainNav className="hidden gap-1 md:flex" admin={admin} />
          <div className="ml-auto flex min-w-0 items-center gap-2">
            <Shortcuts admin={admin} />
            {current.ok ? (
              <Menu
                name={current.value.me.username ?? "Account"}
                email={current.value.me.email}
                admin={admin}
                github={current.value.me.super_admin || current.value.tenants.some(({ role }) => role === "admin")}
                theme={themeOf(jar.get(THEME_COOKIE)?.value)}
              />
            ) : null}
          </div>
        </div>
      </header>
      {current.ok ? (
        children
      ) : (
        <main id="main" className="mx-auto max-w-page px-4 lg:px-6 py-8">
          <h1 className="text-title">Sentinel is not answering</h1>
          <div className="mt-4">
            <Problem fault={current.error} what="your account" />
          </div>
        </main>
      )}
      <StepUp />
      <Toaster />
    </>
  );
}
