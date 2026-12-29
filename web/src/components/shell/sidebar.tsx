import type { Route } from "next";
import type { ReactNode } from "react";
import { Soon } from "@/server/soon";
import type { Tenant } from "@/api/types";
import { ActivityIcon, HistoryIcon, LayoutDashboardIcon, ListEndIcon, SettingsIcon, ServerIcon, ShieldIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { Jump } from "./jump";
import { Mark } from "./mark";
import { AccountMenu, ScopeMenu } from "./menus";
import { Count, Group, PlaceLink, Repositories, RepositoriesSoon, WORDS } from "./sidebar-live";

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

function Place({ href, label, covers, icon, count }: { href: string; label: string; covers?: string; icon: ReactNode; count?: { of: "stuck" | "offline"; read: Promise<unknown> } }) {
  return (
    <li>
      <PlaceLink href={href} tip={label} covers={covers}>
        {icon}
        <span className={WORDS}>{label}</span>
        {count ? (
          <Soon fallback={null}>{() => count.read.then(() => <Count of={count.of} />)}</Soon>
        ) : null}
      </PlaceLink>
    </li>
  );
}

/** All of the sidebar, for the side of the window and for the sheet on a narrow one. */
export function Sidebar({ first, reader: { name, email, github, platform, tenants, scope, settings, mac } }: { /** What it says of the reader's work. */ first: Promise<unknown>; reader: Reader }) {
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
      <nav aria-label="Main" className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto overscroll-contain px-2 py-1 [scrollbar-width:none]">
        <ul className="flex flex-col">
          <Place href="/" label="Overview" icon={<LayoutDashboardIcon />} />
          <Place href="/runs" label="Runs" icon={<ActivityIcon />} />
        </ul>
        <Soon fallback={<RepositoriesSoon />}>{() => first.then(() => <Repositories />)}</Soon>
        <Group title="Manage">
          <Place href="/queue" label="Queue" icon={<ListEndIcon />} count={{ of: "stuck", read: first }} />
          <Place href="/workers" label="Workers" icon={<ServerIcon />} count={{ of: "offline", read: first }} />
          <Place href="/history" label="History" icon={<HistoryIcon />} />
          <Place href={settings} covers="/organizations" label="Settings" icon={<SettingsIcon />} />
          {platform ? <Place href="/platform" label="Platform" icon={<ShieldIcon />} /> : null}
        </Group>
      </nav>
      <div className="border-t px-2 py-2">
        <ul className="flex flex-col">
          <li>
            <AccountMenu name={name} email={email} github={github} />
          </li>
        </ul>
      </div>
    </div>
  );
}
