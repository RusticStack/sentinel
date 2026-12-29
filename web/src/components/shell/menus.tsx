"use client";
import type { Route } from "next";
import { useRouter } from "next/navigation";
import { useState } from "react";
import { explain, post } from "@/api/browser";
import { Building2Icon, ChevronsUpDownIcon, KeyboardIcon, LinkIcon, LogOutIcon, MonitorIcon, MoonIcon, SunIcon, UserIcon } from "@/components/ui/icons";
import { MenuButton } from "@/components/ui/menu-button";
import { toast } from "@/components/form/messages";
import { EVERY, remember, SCOPE_COOKIE, type Theme, THEME_COOKIE } from "./cookies";
import { show } from "./open";
import { ROW, WORDS } from "./sidebar-live";

export function chooseTheme(theme: Theme) {
  document.documentElement.classList.remove("light", "dark");
  if (theme !== "system") document.documentElement.classList.add(theme);
  remember(THEME_COOKIE, theme);
}
export const chosenTheme = (): Theme => (document.documentElement.classList.contains("dark") ? "dark" : document.documentElement.classList.contains("light") ? "light" : "system");

/** Sets what Overview, Runs, Queue, Workers and History are about. */
export function ScopeMenu({ all, one }: { all: { slug: string; role: string }[]; one: string | null }) {
  const router = useRouter();
  return (
    <MenuButton
      menuLabel="Organization"
      align="start"
      className="ml-auto flex h-7 min-w-0 items-center gap-1 rounded-md px-1.5 text-xs text-muted-foreground transition-colors hover:bg-accent hover:text-foreground aria-expanded:bg-accent pointer-coarse:h-10"
      items={[
        {
          choice: "Show the work of",
          value: one ?? EVERY,
          closes: true,
          options: [{ value: EVERY, label: "All organizations" }, ...all.map(({ slug, role }) => ({ value: slug, label: slug, hint: role }))],
          onChange: (slug) => {
            remember(SCOPE_COOKIE, slug);
            router.refresh();
          },
        },
      ]}
    >
      <span className="truncate">{one ?? "All"}</span>
      <span className="sr-only">{one ? "choose an organization" : "organizations, choose one"}</span>
      <ChevronsUpDownIcon className="size-3" />
    </MenuButton>
  );
}

export function AccountMenu({ name, email, github }: { name: string; email: string | null; /** May create or install the GitHub App. */ github: boolean }) {
  const [theme, setTheme] = useState<Theme>("system");

  async function signOut() {
    const result = await post("/api/v1/logout");
    // Only an answer that there is no session left counts as signed out; anything else must not look like it.
    if (result.ok || result.error.status === 401) {
      // Whoever uses this browser next must not read the name of an organization in it.
      remember(SCOPE_COOKIE, "");
      location.assign("/login?reason=signed-out");
    } else toast("failed", `You are still signed in. ${explain(result.error)}`);
  }

  return (
    <MenuButton
      menuLabel="Account"
      data-tip={name}
      side="top"
      align="start"
      menuClassName="w-56"
      className={ROW}
      onPointerDown={() => setTheme(chosenTheme())}
      onFocusCapture={() => setTheme(chosenTheme())}
      items={[
        {
          heading: (
            <>
              <span className="block truncate text-sm font-medium text-foreground">{name}</span>
              {email ? <span className="block truncate">{email}</span> : null}
            </>
          ),
        },
        "separator",
        { label: "Account", icon: <UserIcon />, href: "/account" },
        { label: "All organizations", icon: <Building2Icon />, href: "/organizations" },
        ...(github ? [{ label: "GitHub App", icon: <LinkIcon />, href: "/setup/github" as Route }] : []),
        "separator",
        {
          choice: "Theme",
          value: theme,
          options: [
            { value: "system", label: "System", icon: <MonitorIcon /> },
            { value: "light", label: "Light", icon: <SunIcon /> },
            { value: "dark", label: "Dark", icon: <MoonIcon /> },
          ],
          onChange: (next) => {
            chooseTheme(next as Theme);
            setTheme(next as Theme);
          },
        },
        "separator",
        { label: "Keyboard shortcuts", icon: <KeyboardIcon />, hint: "?", onSelect: () => show("help") },
        { label: "Sign out", icon: <LogOutIcon />, onSelect: signOut },
      ]}
    >
      <span aria-hidden="true" className="-mx-0.5 flex size-5 shrink-0 items-center justify-center rounded-md bg-secondary text-2xs font-semibold text-foreground uppercase">
        {name.charAt(0)}
      </span>
      <span className={WORDS}>
        {name}
        <span className="sr-only">account menu</span>
      </span>
    </MenuButton>
  );
}
