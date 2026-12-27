import type { ReactNode } from "react";
import { Messages } from "@/components/form/messages";
import { StepUp } from "@/components/form/step-up";
import { Mark } from "@/components/shell/mark";
import { ActivityIcon, ChartNoAxesColumnIcon, LayoutDashboardIcon, ListEndIcon, ServerIcon, SettingsIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { required, session } from "@/server/controller";
import { Problem } from "@/components/page/load";

const PLACES = [
  { label: "Overview", href: "/", icon: LayoutDashboardIcon },
  { label: "Runs", href: "/", icon: ActivityIcon },
  { label: "Queue", href: "/queue", icon: ListEndIcon },
  { label: "Workers", href: "/workers", icon: ServerIcon },
  { label: "History", href: "/history", icon: ChartNoAxesColumnIcon },
  { label: "Settings", href: "/organizations", icon: SettingsIcon },
] as const;

/* Holds the place of the shell's own until that is here. */
export default async function AppLayout({ children }: { children: ReactNode }) {
  const current = await session().then(required);
  return (
    <div className="[--side:0px] md:pt-2 md:pr-2 md:pb-2 md:pl-(--side) md:[--side:3rem] lg:[--side:14.5rem]">
      <div aria-hidden="true" className="pointer-events-none fixed inset-y-2 right-2 left-(--side) z-30 hidden rounded-lg shadow-[0_0_0_100vmax_var(--frame),inset_0_0_0_1px_var(--border)] md:block" />
      <nav aria-label="Main" className="fixed inset-y-0 left-0 z-40 hidden w-(--side) flex-col gap-0.5 p-2 text-muted-foreground md:flex">
        <span className="mb-10 flex h-7 items-center gap-2.5 px-2 text-foreground">
          <Mark />
          <span className="font-semibold max-lg:hidden">Sentinel</span>
        </span>
        {PLACES.map(({ label, href, icon: Icon }) => (
          <Link key={label} href={href} aria-current={label === "Settings" ? "page" : undefined} className="flex h-7 items-center gap-2.5 rounded-md px-2 hover:bg-accent aria-[current]:bg-accent aria-[current]:text-foreground">
            <Icon className="size-4" />
            <span className="max-lg:sr-only">{label}</span>
          </Link>
        ))}
      </nav>
      <main id="main" className="min-h-[calc(100dvh-1rem)] min-w-0">
        {current.ok ? children : <Problem fault={current.error} what="your account" />}
      </main>
      <StepUp />
      <Messages />
    </div>
  );
}
