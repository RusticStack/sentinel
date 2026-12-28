"use client";
import { PanelLeftIcon, SearchIcon } from "@/components/ui/icons";
import { buttonVariants } from "@/components/ui/button";
import { remember, SIDEBAR_COOKIE } from "./cookies";
import { show } from "./open";

/** Folds the sidebar to its icons and back, where there is room for both. */
export function toggleSidebar() {
  if (!matchMedia("(width >= 64rem)").matches) return show("menu");
  const shell = document.getElementById("shell")!;
  const folds = shell.dataset.sidebar !== "collapsed";
  if (folds) shell.dataset.sidebar = "collapsed";
  else delete shell.dataset.sidebar;
  remember(SIDEBAR_COOKIE, folds ? "collapsed" : "");
}

export const SidebarToggle = () => (
  <>
    <button type="button" aria-label="Menu" aria-haspopup="dialog" onClick={() => show("menu")} className={buttonVariants({ variant: "ghost", size: "icon-sm", className: "text-faint! lg:hidden" })}>
      <PanelLeftIcon />
    </button>
    <button type="button" aria-label="Toggle sidebar" aria-keyshortcuts="[" data-tip="Toggle sidebar" data-tip-key="[" onClick={toggleSidebar} className={buttonVariants({ variant: "ghost", size: "icon-sm", className: "text-faint! max-lg:hidden" })}>
      <PanelLeftIcon />
    </button>
  </>
);

/** On a phone the sidebar and its field are out of sight. */
export const SearchButton = () => (
  <button type="button" aria-label="Jump to" aria-haspopup="dialog" onClick={() => show("palette")} className={buttonVariants({ variant: "ghost", size: "icon-sm", className: "md:hidden" })}>
    <SearchIcon />
  </button>
);
