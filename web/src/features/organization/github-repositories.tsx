"use client";
import { useRouter } from "next/navigation";
import { lazy, Suspense, useDeferredValue, useEffect, useState } from "react";
import type { AddedRepositories, GithubRepository, Installation } from "@/api/sources";
import { BusyButton } from "@/components/form/busy-button";
import { FormProblem } from "@/components/form/form-problem";
import { toast } from "@/components/form/messages";
import { useChange, why } from "@/components/form/use-change";
import { Ago } from "@/components/time/elapsed";
import { Button } from "@/components/ui/button";
import { Checkbox, Switch } from "@/components/ui/checkbox";
import { SearchIcon } from "@/components/ui/icons";
import { InputGroup, InputGroupInput } from "@/components/ui/input-group";
import { Link } from "@/components/ui/link";
import { count } from "@/lib/format";
import { organizationHref } from "@/lib/places";
import { namedRepositoryHref, repositoryHref } from "@/lib/routes";

const Confirm = lazy(() => import("@/components/form/confirm"));

const FILTERED_FROM = 12;
/** Rows drawn at once for one account. */
const PAGE = 100;
/** A request takes this many. */
const MOST = 500;
/** An account that is followed has its repositories added within seconds. */
const FOLLOWED_AFTER_MS = 4000;

export function GithubRepositories({ slug, installations, repositories }: { slug: string; installations: Installation[]; repositories: GithubRepository[] }) {
  const router = useRouter();
  const { busy, send, press } = useChange();
  const [chosen, setChosen] = useState<ReadonlySet<number>>(() => {
    // The only one there is needs no choosing.
    const [first, ...others] = repositories.filter(({ archived }) => !archived);
    return new Set(first && !first.added && !others.length ? [first.id] : []);
  });
  const [text, setText] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [releasing, setReleasing] = useState<Installation | null>(null);
  const [followed, setFollowed] = useState(0);
  const wanted = useDeferredValue(text.trim().toLowerCase());
  const path = `/api/v1/tenants/${encodeURIComponent(slug)}/github`;
  // One that was added meanwhile, here or by following, is not chosen any more.
  const picked = repositories.filter((each) => chosen.has(each.id) && !each.added);

  useEffect(() => {
    if (!followed) return;
    const later = setTimeout(() => router.refresh(), FOLLOWED_AFTER_MS);
    return () => clearTimeout(later);
  }, [followed, router]);

  function choose(ids: number[], on: boolean) {
    const next = new Set(chosen);
    for (const id of ids) {
      if (on) next.add(id);
      else next.delete(id);
    }
    setChosen(next);
  }

  async function add() {
    setProblem(null);
    if (picked.length > MOST) return setProblem(`Choose up to ${MOST} at once.`);
    const added: AddedRepositories["repositories"] = [];
    for (const { id } of installations) {
      const ids = picked.filter(({ installation }) => installation === id).map((each) => each.id);
      if (!ids.length) continue;
      const result = await send<AddedRepositories>("add", `${path}/repositories`, { body: { installation: id, repositories: ids } });
      if (!result.ok) return setProblem(`${added.length ? `${count(added.length, "repository was", "repositories were")} added, the rest not. ` : ""}${why(result.error)}`);
      added.push(...result.value.repositories);
    }
    const [first] = added;
    if (!first) return;
    toast("done", added.length === 1 ? `${first.name} is added.` : `${added.length} repositories are added. `);
    router.push(added.length === 1 ? repositoryHref(first.repository, "settings") : organizationHref(slug, "repositories", { show: "waiting" }));
  }

  return (
    <>
      {repositories.length >= FILTERED_FROM ? (
        <div className="border-t px-(--gutter) py-3">
          <InputGroup className="sm:max-w-72">
            <SearchIcon className="size-4 shrink-0" />
            <InputGroupInput type="search" aria-label="Find a repository on GitHub" placeholder="Name" value={text} onChange={(event) => setText(event.currentTarget.value)} autoComplete="off" spellCheck={false} />
          </InputGroup>
        </div>
      ) : null}
      {installations.map((installation) => {
        const { id, account, state, follow, settings_url } = installation;
        const all = repositories.filter((each) => each.installation === id);
        return (
          <section key={id} aria-labelledby={id} className="border-t">
            <div className="flex min-h-10 items-center justify-between gap-4 px-(--gutter)">
              <h2 id={id} className="min-w-0 truncate text-sm font-medium">
                {account} <span className="font-normal text-muted-foreground">on GitHub</span>
              </h2>
              <Button variant="ghost" size="sm" className="-mr-2.5" onClick={() => setReleasing(installation)}>
                Disconnect<span className="sr-only"> {account}</span>
              </Button>
            </div>
            {state === "active" ? (
              <>
                <label className="flex cursor-pointer items-start gap-2.5 border-t px-(--gutter) py-2.5">
                  <Switch
                    checked={follow}
                    disabled={busy !== null}
                    onChange={async () => {
                      const done = follow ? `New repositories of ${account} are no longer added by themselves.` : `Every repository of ${account} is being added.`;
                      if (await press(id, `${path}/installations/${id}`, { method: "PUT", body: { follow: !follow } }, done, "Nothing changed.")) setFollowed((times) => times + 1);
                    }}
                  />
                  <span className="min-w-0">
                    <span className="block">Add every repository, also the ones created later</span>
                    <span className="block text-xs text-muted-foreground">One without a pipeline costs a look at each push and shows nothing on GitHub. Archived ones are left out.</span>
                  </span>
                </label>
                <Rows slug={slug} account={account} repositories={all.filter(({ full_name }) => full_name.toLowerCase().includes(wanted))} filtered={wanted !== ""} chosen={chosen} onChoose={choose} />
                <p className="border-t px-(--gutter) py-2.5 text-xs text-muted-foreground">
                  One is missing?{" "}
                  <a href={settings_url} className="underline decoration-line-strong hover:text-foreground">
                    Give the App access to it on GitHub
                  </a>
                  , then come back.
                </p>
              </>
            ) : (
              <p className="border-t px-(--gutter) py-3 text-muted-foreground">
                <span className="font-medium text-warn">{state === "suspended" ? "The App is suspended." : "The App waits for permissions."}</span> {state === "suspended" ? "None of its repositories builds until an owner resumes it" : "An owner has not accepted yet what the App asks for"}.{" "}
                <a href={settings_url} className="text-foreground underline decoration-line-strong">
                  Open it on GitHub
                </a>
              </p>
            )}
          </section>
        );
      })}
      {picked.length || problem ? (
        <div className="sticky bottom-0 z-10 flex flex-wrap items-center gap-x-2 gap-y-2 border-t bg-background px-(--gutter) py-3 md:bottom-2">
          <BusyButton variant="primary" busy={busy === "add"} onClick={add}>
            {busy === "add" ? "Adding…" : `Add ${count(picked.length, "repository", "repositories")}`}
          </BusyButton>
          <Button variant="ghost" onClick={() => (setChosen(new Set()), setProblem(null))}>
            Clear
          </Button>
          <FormProblem>{problem}</FormProblem>
        </div>
      ) : null}
      <Suspense fallback={null}>
        {releasing ? (
          <Confirm
            title={`Disconnect ${releasing.account}?`}
            action="Disconnect"
            keep="Cancel"
            onClose={() => setReleasing(null)}
            onConfirm={async () => {
              const result = await send("release", `${path}/installations/${releasing.id}`, { method: "DELETE" }, `${releasing.account} is disconnected.`);
              return result.ok ? null : why(result.error);
            }}
          >
            <p>{releasing.repositories ? `Its ${count(releasing.repositories, "added repository stops", "added repositories stop")} building at once.` : "None of its repositories is added."} It can be connected again later.</p>
            <p>Runs, secrets and settings stay. Connecting it again brings the repositories back.</p>
          </Confirm>
        ) : null}
      </Suspense>
    </>
  );
}

function Rows({ slug, account, repositories, filtered, chosen, onChoose }: { slug: string; account: string; repositories: GithubRepository[]; filtered: boolean; chosen: ReadonlySet<number>; onChoose: (ids: number[], on: boolean) => void }) {
  const [drawn, setDrawn] = useState(PAGE);
  // The controller sends the newest push first. What can be chosen comes before what cannot.
  const rank = ({ added, archived }: GithubRepository) => (archived ? 2 : added ? 1 : 0);
  const sorted = repositories.toSorted((a, b) => rank(a) - rank(b));
  const open = sorted.filter((each) => rank(each) === 0).map(({ id }) => id);
  const on = open.filter((id) => chosen.has(id)).length;
  if (!sorted.length) return <p className="border-t px-(--gutter) py-3 text-muted-foreground">{filtered ? "No name matches." : "GitHub shows the App no repository of this account."}</p>;
  return (
    <>
      {open.length > 1 ? (
        <label className="flex min-h-9 cursor-pointer items-center gap-2.5 border-t bg-well px-(--gutter) text-xs text-muted-foreground hover:text-foreground pointer-coarse:min-h-10">
          <Checkbox
            ref={(box) => {
              if (box) box.indeterminate = on > 0 && on < open.length;
            }}
            checked={on === open.length}
            onChange={() => onChoose(open, on < open.length)}
          />
          <span>
            Choose {filtered ? "these" : "all"} {open.length}
            <span className="sr-only"> of {account}</span>
          </span>
        </label>
      ) : null}
      <ul className="border-t">
        {sorted.slice(0, drawn).map(({ id, full_name, added, known, archived, fork, private: hidden, pushed_ms }) => {
          const name = full_name.startsWith(`${account}/`) ? full_name.slice(account.length + 1) : full_name;
          const facts = [hidden ? "Private" : "Public", fork ? "fork" : "", known && !added ? "was here before, its runs come back" : ""].filter(Boolean).join(", ");
          const open = !added && !archived;
          const Row = open ? "label" : "div";
          return (
            <li key={id} className="border-b last:border-b-0">
              <Row className={`flex min-h-10 items-center gap-2.5 px-(--gutter) py-2 ${open ? "cursor-pointer transition-colors hover:bg-muted has-checked:bg-accent" : ""}`}>
                {open ? <Checkbox checked={chosen.has(id)} onChange={(event) => onChoose([id], event.currentTarget.checked)} /> : <span className="size-4 shrink-0" />}
                <span className="min-w-0 flex-1 md:flex md:items-baseline md:gap-3">
                  <span title={full_name} className={`block truncate ${open ? "font-medium" : "text-muted-foreground"}`}>
                    {name}
                  </span>
                  <span className="block min-w-0 truncate text-xs text-muted-foreground">{facts}</span>
                </span>
                <span className="shrink-0 text-right text-xs text-muted-foreground">
                  {added ? (
                    <Link href={namedRepositoryHref(slug, added, "settings")} className="underline decoration-line-strong hover:text-foreground">
                      Added{added === name ? "" : ` as ${added}`}
                      <span className="sr-only">: {name}</span>
                    </Link>
                  ) : archived ? (
                    "Archived on GitHub"
                  ) : pushed_ms ? (
                    <>
                      Pushed <Ago ms={pushed_ms} />
                    </>
                  ) : (
                    "Never pushed"
                  )}
                </span>
              </Row>
            </li>
          );
        })}
      </ul>
      {sorted.length > drawn ? (
        <div className="flex items-center gap-3 border-t px-(--gutter) py-3 text-muted-foreground">
          <Button size="sm" onClick={() => setDrawn(drawn + PAGE)}>
            Show more
          </Button>
          {drawn} of {sorted.length}
        </div>
      ) : null}
    </>
  );
}
