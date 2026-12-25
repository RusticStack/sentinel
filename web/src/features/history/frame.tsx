import Form from "next/form";
import type { Route } from "next";
import type { ReactNode } from "react";
import { durationsHref, flakyHref, searchLogsHref } from "@/lib/places";
import { allRepositories } from "@/server/organizations";
import { buttonLook } from "@/ui/button";
import { Field } from "@/ui/field";
import { Link } from "@/ui/link";
import { Page } from "@/ui/page";

const VIEWS = [
  { key: "durations", label: "Durations", href: durationsHref },
  { key: "flaky", label: "Flaky tests", href: flakyHref },
  { key: "search", label: "Log search", href: searchLogsHref },
] as const;

/** The frame of the history pages. The repository stays the same when the reader goes from one view to the next. */
export function HistoryPage({ view, title, repo, children }: { view: (typeof VIEWS)[number]["key"]; title: string; repo: string | null; children: ReactNode }) {
  return (
    <Page title={title}>
      <nav aria-label="History" className="mt-3 -ml-3">
        <ul className="flex flex-wrap gap-1">
          {VIEWS.map(({ key, label, href }) => (
            <li key={key}>
              <Link
                href={href({ repo })}
                aria-current={key === view ? "page" : undefined}
                className="flex min-h-8 items-center rounded-control px-3 hover:bg-surface aria-[current]:bg-raised aria-[current]:font-semibold"
              >
                {label}
              </Link>
            </li>
          ))}
        </ul>
      </nav>
      {children}
    </Page>
  );
}

/** A plain GET form, so that every view is an address. `children` are the fields of one view beside the repository. */
export async function RepositoryForm({ action, label, submit, repo, children }: { action: Route; label: string; submit: string; repo: string | null; children?: ReactNode }) {
  const { names, complete } = await allRepositories();
  const options = repo && !names.includes(repo) ? [repo, ...names] : names;
  return (
    <Form action={action} role="search" aria-label={label} className="mt-4 flex flex-wrap items-start gap-3">
      <Field label="Repository" className="w-full sm:w-64" hint={complete ? undefined : "Some repositories could not be listed."}>
        {(wiring) => (
          <select key={repo} {...wiring} name="repo" required defaultValue={repo ?? ""} className="field">
            {repo ? null : (
              <option value="" disabled>
                Choose one
              </option>
            )}
            {options.map((name) => (
              <option key={name}>{name}</option>
            ))}
          </select>
        )}
      </Field>
      {children}
      <button type="submit" className={buttonLook("plain", "mt-[1.4375rem]")}>
        {submit}
      </button>
    </Form>
  );
}

export function WindowField({ label, name, value, options }: { label: string; name: string; value: string; options: { value: string; label: string }[] }) {
  return (
    <Field label={label} className="w-40">
      {(wiring) => (
        <select key={value} {...wiring} name={name} defaultValue={value} className="field">
          {options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </select>
      )}
    </Field>
  );
}
