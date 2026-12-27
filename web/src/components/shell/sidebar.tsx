import type { Route } from "next";
import { type ReactNode, Suspense } from "react";
import type { Tenant } from "@/api/types";
import { ActivityIcon, HistoryIcon, LayoutDashboardIcon, ListEndIcon, SettingsIcon, ServerIcon, ShieldIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { Jump } from "./jump";
import { Mark } from "./mark";
import { AccountMenu, ScopeMenu } from "./menus";
import { Cores, Count, PlaceLink, Repositories, RepositoriesSoon, WORDS } from "./sidebar-live";

export interface Reader {
  name: string;
  email: string | null;
  github: boolean;
  platform: boolean;
  tenants: Tenant[];
  scope: string | null;
  settings: Route;
  /** Writes the palette's keys as a Mac does. */
  mac: boolean;
}

function Place({ href, label, covers, icon, count }: { href: string; label: string; covers?: string; icon: ReactNode; count?: "running" | "stuck" | "offline" }) {
  return (
    <li>
      <PlaceLink href={href} tip={label} covers={covers}>
        {icon}
        <span className={WORDS}>{label}</span>
        {count ? (
          <Suspense fallback={null}>
            <Count of={count} />
          </Suspense>
        ) : null}
      </PlaceLink>
    </li>
  );
}

/** All of the sidebar, for the side of the window and for the sheet on a narrow one. */
export function Sidebar({ reader: { name, email, github, platform, tenants, scope, settings, mac } }: { reader: Reader }) {
  return (
    <div data-tips="rail" className="flex h-full flex-col text-sm">
      <div className="flex flex-col gap-1.5 px-2 pt-2 pb-1.5">
        <div className="flex h-8 min-w-0 items-center gap-1 pointer-coarse:h-10">
          <Link href="/" data-tip="Sentinel" className="flex h-7.5 shrink-0 items-center gap-2.5 rounded-md px-2 font-semibold focus-visible:outline-offset-[-2px]">
            <Mark />
            <span className="rail:sr-only">Sentinel</span>
          </Link>
          <div className="ml-auto flex min-w-0 rail:hidden">{tenants.length > 1 ? <ScopeMenu all={tenants.map(({ slug, role }) => ({ slug, role }))} one={scope} /> : tenants[0] ? <span className="truncate px-1.5 text-xs text-faint">{tenants[0].slug}</span> : null}</div>
        </div>
        <Jump keys={mac ? "⌘ K" : "Ctrl K"} />
      </div>
      <nav aria-label="Main" className="flex min-h-0 flex-1 flex-col gap-3 overflow-y-auto overscroll-contain px-2 py-1 [scrollbar-width:none]">
        <ul className="flex flex-col">
          <Place href="/" label="Overview" icon={<LayoutDashboardIcon />} />
          <Place href="/runs" label="Runs" icon={<ActivityIcon />} count="running" />
          <Place href="/queue" label="Queue" icon={<ListEndIcon />} count="stuck" />
          <Place href="/workers" label="Workers" icon={<ServerIcon />} count="offline" />
          <Place href="/history" label="History" icon={<HistoryIcon />} />
        </ul>
        <Suspense fallback={<RepositoriesSoon />}>
          <Repositories />
        </Suspense>
      </nav>
      <div className="flex flex-col gap-1 px-2 pt-2 pb-2">
        <Suspense fallback={<div className="h-[50px] rail:hidden" />}>
          <Cores every={platform} />
        </Suspense>
        <ul className="flex flex-col">
          <Place href={settings} covers="/organizations" label="Settings" icon={<SettingsIcon />} />
          {platform ? <Place href="/platform" label="Platform" icon={<ShieldIcon />} /> : null}
          <li>
            <AccountMenu name={name} email={email} github={github} />
          </li>
        </ul>
      </div>
    </div>
  );
}
