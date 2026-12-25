import Form from "next/form";
import { Link } from "@/ui/link";
import { feedHref } from "@/lib/routes";
import { buttonLook } from "@/ui/button";
import { Field } from "@/ui/field";
import { FocusSearch } from "./focus-search";
import type { FeedQuery } from "./query";

/** A plain GET form: the filter is the address, so it can be shared, bookmarked and gone back to. */
export function FeedFilterForm({
  query,
  repositories,
  incomplete = false,
}: {
  query: FeedQuery;
  repositories: string[];
  incomplete?: boolean;
}) {
  const options = query.repo && !repositories.includes(query.repo) ? [query.repo, ...repositories] : repositories;
  return (
    <Form action="/" role="search" aria-label="Find runs" className="mt-4 grid grid-cols-[9rem_minmax(0,1fr)] gap-3 sm:grid-cols-[minmax(0,16rem)_9rem_minmax(0,16rem)_auto] sm:items-start">
      <Field label="Repository" className="max-sm:col-span-full" hint={incomplete ? "Some repositories could not be listed." : undefined}>
        {(wiring) => (
          <select {...wiring} name="repo" defaultValue={query.repo ?? ""} className="field">
            <option value="">All repositories</option>
            {options.map((name) => (
              <option key={name}>{name}</option>
            ))}
          </select>
        )}
      </Field>
      <Field label="Search by">
        {(wiring) => (
          <select {...wiring} name="by" defaultValue={query.by} className="field">
            <option value="ref">Branch</option>
            <option value="pr">Pull request</option>
            <option value="sha">Commit</option>
          </select>
        )}
      </Field>
      <Field label="Name or number" error={query.problem}>
        {(wiring) => (
          <input {...wiring} name="q" type="search" defaultValue={query.q} autoComplete="off" autoCapitalize="none" spellCheck={false} maxLength={200} className="field" />
        )}
      </Field>
      <div className="flex gap-3 sm:pt-[1.4375rem]">
        <button type="submit" className={buttonLook()}>
          Show runs
        </button>
        {query.repo || query.q ? (
          <Link href={feedHref()} className={buttonLook("quiet")}>
            Clear
          </Link>
        ) : null}
      </div>
      <FocusSearch />
    </Form>
  );
}
