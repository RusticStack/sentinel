"use client";
import { buttonVariants } from "@/components/ui/button";
import { ChevronDownIcon } from "@/components/ui/icons";
import { Link } from "@/components/ui/link";
import { MenuButton } from "@/components/ui/menu-button";
import { addRepositoriesHref } from "@/lib/places";

const WORDS = (
  <>
    Add<span className="max-sm:sr-only"> repositories</span>
  </>
);

/** Every repository belongs to one organization, so whoever administers several says which. */
export function AddRepositories({ to }: { to: string[] }) {
  const look = buttonVariants({ size: "sm" });
  if (!to[0]) return null;
  if (to.length === 1) {
    return (
      <Link href={addRepositoriesHref(to[0])} className={look}>
        {WORDS}
      </Link>
    );
  }
  return (
    <MenuButton menuLabel="Add repositories to" items={() => to.map((slug) => ({ label: `To ${slug}`, href: addRepositoriesHref(slug) }))} className={look}>
      {WORDS}
      <ChevronDownIcon className="size-3.5 text-faint" />
    </MenuButton>
  );
}
