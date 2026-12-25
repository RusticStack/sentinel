"use client";
import { Link } from "@/ui/link";
import type { Route } from "next";
import { usePathname } from "next/navigation";
import { useRef, useState } from "react";
import { explain, post } from "@/api/browser";
import { Button } from "./button";
import { placesFor } from "./nav";
import { THEME_COOKIE, type Theme } from "./theme";
import { toast } from "./toast";

export function MainNav({ className, admin, onGo }: { className: string; admin: boolean; onGo?: () => void }) {
  const path = usePathname();
  return (
    <nav aria-label="Main" className={className}>
      {placesFor(admin).map(({ label, href, covers }) => (
        <Link
          key={href}
          href={href}
          onClick={onGo}
          aria-current={covers(path) ? "page" : undefined}
          className="flex min-h-8 items-center rounded-control px-3 font-semibold hover:bg-surface aria-[current]:bg-raised"
        >
          {label}
        </Link>
      ))}
    </nav>
  );
}

/** The account, the theme and, on a narrow screen, the navigation. */
export function Menu({ name, email, admin, github, theme }: { name: string; email: string | null; admin: boolean; /** May set up or install the GitHub App. */ github: boolean; theme: Theme }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [leaving, setLeaving] = useState(false);
  const close = () => dialog.current?.close();

  async function signOut() {
    setLeaving(true);
    const result = await post("/api/v1/logout");
    // Only an answer that there is no session left counts as signed out; anything else must not look like it.
    if (result.ok || result.error.status === 401) {
      location.assign("/login?reason=signed-out");
      return;
    }
    setLeaving(false);
    close();
    toast("failed", `You are still signed in. ${explain(result.error)}`);
  }

  return (
    <>
      <button
        type="button"
        className="control max-w-48 border-transparent hover:bg-surface"
        aria-haspopup="dialog"
        onClick={() => dialog.current?.showModal()}
      >
        <span className="md:hidden">Menu</span>
        <span className="hidden truncate md:inline">{name}</span>
        <svg viewBox="0 0 12 12" className="size-3 shrink-0" fill="none" stroke="currentColor" strokeWidth="1.75" aria-hidden="true">
          <path d="m2 4 4 4 4-4" />
        </svg>
      </button>
      <dialog
        ref={dialog}
        aria-label="Menu"
        // A press on the backdrop lands on the dialog element itself, not on anything inside it.
        onClick={(event) => event.target === dialog.current && close()}
        className="fixed top-2 right-2 left-auto m-0 w-[min(20rem,calc(100%-1rem))] rounded-panel border border-edge bg-ground text-ink"
      >
        <div className="space-y-4 p-4">
          <div className="flex items-start justify-between gap-3">
            <p className="min-w-0">
              <span className="block font-semibold break-words">{name}</span>
              {email ? <span className="block text-small break-words text-quiet">{email}</span> : null}
            </p>
            <Button onClick={close}>Close</Button>
          </div>
          <MainNav className="md:hidden" admin={admin} onGo={close} />
          <ul className="-mx-3">
            <MenuLink href="/account" onGo={close}>
              Account
            </MenuLink>
            {github ? (
              <MenuLink href="/setup/github" onGo={close}>
                GitHub App
              </MenuLink>
            ) : null}
          </ul>
          <ThemeChoice initial={theme} />
          <Button className="w-full" busy={leaving} onClick={signOut}>
            {leaving ? "Signing out…" : "Sign out"}
          </Button>
        </div>
      </dialog>
    </>
  );
}

function MenuLink({ href, onGo, children }: { href: Route; onGo: () => void; children: string }) {
  return (
    <li>
      <Link href={href} onClick={onGo} className="flex min-h-8 items-center rounded-control px-3 hover:bg-surface">
        {children}
      </Link>
    </li>
  );
}

function ThemeChoice({ initial }: { initial: Theme }) {
  const [theme, setTheme] = useState(initial);
  const choose = (next: Theme) => {
    setTheme(next);
    document.documentElement.classList.remove("light", "dark");
    if (next !== "system") document.documentElement.classList.add(next);
    const secure = location.protocol === "https:" ? "; Secure" : "";
    document.cookie = `${THEME_COOKIE}=${next}; Path=/; Max-Age=31536000; SameSite=Lax${secure}`;
  };
  return (
    <fieldset>
      <legend className="mb-1 text-small font-semibold">Theme</legend>
      <div className="grid grid-cols-3 gap-1 rounded-control bg-surface p-1">
        {(["system", "light", "dark"] as const).map((option) => (
          <label
            key={option}
            className="flex min-h-8 cursor-pointer items-center justify-center rounded-control border border-transparent has-checked:border-edge has-checked:bg-ground has-checked:font-semibold has-focus-visible:outline-2 has-focus-visible:outline-ink"
          >
            <input type="radio" name="theme" value={option} checked={theme === option} onChange={() => choose(option)} className="sr-only" />
            {option.charAt(0).toUpperCase() + option.slice(1)}
          </label>
        ))}
      </div>
    </fieldset>
  );
}
