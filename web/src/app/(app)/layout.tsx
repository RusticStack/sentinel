import type { Route } from "next";
import { cookies, headers } from "next/headers";
import type { ReactNode } from "react";
import { Messages } from "@/components/form/messages";
import { StepUp } from "@/components/form/step-up";
import { Problem } from "@/components/page/load";
import { SIDEBAR_COOKIE, ZONE_COOKIE, zoneOf } from "@/components/shell/cookies";
import { Host } from "@/components/shell/host";
import { LiveStanding } from "@/components/shell/live";
import { type Reader, Sidebar } from "@/components/shell/sidebar";
import { type ShellParts, shellPath, TOPICS } from "@/components/shell/standing";
import { ClockOf } from "@/lib/clock";
import { placesFor } from "@/lib/nav";
import { organizationHref } from "@/lib/places";
import { readAggregate, required, session } from "@/server/controller";
import { scope } from "@/server/scope";
import { ZoneOf } from "@/lib/zone";

export default async function AppLayout({ children }: { children: ReactNode }) {
  const [current, chosen, jar, sent] = await Promise.all([session().then(required), scope(), cookies(), headers()]);
  if (!current.ok) {
    return (
      <main id="main" className="mx-auto max-w-xl px-(--gutter) py-16">
        <h1 className="text-xl">Sentinel is not answering</h1>
        <div className="mt-4">
          <Problem fault={current.error} what="your account" />
        </div>
      </main>
    );
  }
  const { me, tenants } = current.value;
  const settings: Route = chosen.one ? organizationHref(chosen.one) : "/organizations";
  const reader: Reader = {
    name: me.display_name,
    email: me.email,
    github: me.super_admin,
    platform: me.super_admin,
    tenants,
    scope: chosen.one,
    settings,
    mac: /Mac|iPhone|iPad/.test(sent.get("user-agent") ?? ""),
  };
  const reads = { one: chosen.narrow, slugs: chosen.chosen, platform: me.super_admin };
  // One element for both places, so that it travels once.
  const first = readAggregate<ShellParts>(shellPath(TOPICS, reads)).then((answer) => (answer.ok ? answer.value : {}));
  const at = Date.now();
  const sidebar = <Sidebar first={first} reader={reader} />;
  return (
    <div id="shell" className="shell" data-sidebar={jar.get(SIDEBAR_COOKIE)?.value === "collapsed" ? "collapsed" : undefined}>
      <a href="#main" className="fixed top-2 left-2 z-50 -translate-y-20 rounded-md bg-primary px-3 py-2 font-medium text-primary-foreground focus:translate-y-0">
        Skip to content
      </a>
      <ClockOf at={at}>
      <LiveStanding reader={me.user} first={first} chosen={reads} at={at} position={me.changes ?? null}>
        <aside aria-label="Sidebar" className="sidebar fixed inset-y-0 left-0 z-40 w-(--sidebar-width) max-md:hidden">
          {sidebar}
        </aside>
        <div aria-hidden="true" className="shell-frame" />
        <div className="md:py-2 md:pr-(--page-right) md:pl-(--page-left)">
          <main id="main" tabIndex={-1} className="flex min-h-svh min-w-0 flex-col outline-none md:min-h-[calc(100svh-1rem)]">
            <ZoneOf guess={zoneOf(jar.get(ZONE_COOKIE)?.value)}>{children}</ZoneOf>
          </main>
        </div>
        <Host places={placesFor({ settings, platform: me.super_admin })} mac={reader.mac} tenant={chosen.narrow} slugs={chosen.chosen}>
          {sidebar}
        </Host>
      </LiveStanding>
      </ClockOf>
      <StepUp />
      <Messages />
    </div>
  );
}
