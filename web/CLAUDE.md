# The web interface

Next.js 16.5 with React 19.3, Tailwind 4 and parts of shadcn/ui on UI SDK. `docs/web-ui.md` says who answers what and which views there are. No library is added for something `src/components` has.

## A new page needs

- `TopBar` first, then `PageHead` with one sentence that says what is the case. Pages of an organization, of the platform and of History use `OrganizationPage`, `PlatformPage` and `HistoryFrame`, which bring both.
- What the server reads through `<Soon fallback={…}>{() => contents()}</Soon>` (`src/server/soon.tsx`), never through `<Suspense>`. React shows what replaces a painted fallback no sooner than 300 ms after it, even when the read took 5 ms. An async component inside the contents holds the whole page back: give a slow one a `Soon` of its own.
- `Load` or `Problem` for every read. A read that failed is not an empty list.
- Its address in `src/lib/routes.ts` or `src/lib/places.ts`, a line in `scripts/budget.mjs`, in `test/shots.ts` or `test/shots-office.ts`, in the views of `docs/web-ui.md`, and a test in `test/browser`.

## Use what is there

| For | Part |
|---|---|
| a row of a list; a run in any list | `table/list-row`; `features/feed/row` (`RunRow`) |
| a table | `table/data-table`; a row that has a page gets `opens` and one `RowLink` |
| a list that changes while somebody looks | `useChanges` for the news, `useStill` so that no row moves under a pointer |
| a page of the server that has to follow | `<Refresh on={[…]} at={at} />` |
| a change | `useChange`: asks for the proof, reads the page again, then reports. Do not call `toast` beside it: before the page shows the change, a row can still move away from under a menu |
| a dialog, or anything else fetched when it is opened | `later` (`src/lib/later.tsx`), never `lazy`: its fallback, even an empty one, costs the same 300 ms |
| a form | `form/use-form`, which also sends it with `POST` where the script does not run. Only a search may be a plain `<form>`: a browser puts that into the address |
| a question before a change with consequences | `form/confirm`, with `later` |
| what cannot be taken back: deletes for good or stops others at once | `form/final`, with `later`; the controller judges its proof (`routes/proof.rs`) |
| a menu | `ui/menu-button`, which loads its script when a pointer comes near |

## What costs time when it is not known

- A file with "use client" that takes one helper from a large module brings all of it to every page that uses it. `pnpm budget --files` shows the parts. Raise a limit only with a reason.
- Colours, sizes and corners exist only as tokens (`src/app/globals.css`); Tailwind's own palette is gone. A page begins at the sidebar and is at most 2400 px wide, by the shell; only a log takes more, with `data-wide`. From 1920 px on (`3xl:`) a page gives the width a use: the overview has three columns, a run in a list its reason beside the title, a table one column that takes the rest.
- The server does not know the reader's zone at the first visit. Times go through `Ago`, `Elapsed` and `useZone`; anything else differs between server and browser.
- Text of a commit, a branch, a job or a log is hostile and can be of any length.
- Members of one organization must not notice that another exists: no totals, names or gaps that would be different without it. Only the platform's pages say more.
- Two answers can arrive in the wrong order; `newerWork` keeps the later one.
- The fake controller (`test/fake`) says what we believe. `test/fixtures/answers.json` comes from the real one and wins.

In browser tests:

- Press once. The page does what was pressed or typed before its script was there (`shell/early.tsx`), so a press that is repeated until it works hides a fault. Arrow keys are not kept.
- A test that counts requests, hides the tab or moves a pointer waits for `follows` first: only then does the page listen for all of that.
- `networkidle` never comes, because the event stream stays open. Wait for what a person would see.
- A page that is streamed has its contents twice for a moment, once hidden. Wait for visibility, not for presence.
- If all tests fail in `serving`, the build failed.
- `fake("slow", { match, ms })` finds what only fails on a busy machine.

## Checking

```sh
scripts/verify/on-host.sh NAME 'cd web && pnpm install --frozen-lockfile && pnpm typecheck && pnpm test:unit &&
  pnpm build && pnpm budget && pnpm exec playwright test feed overview'
```

`node test/shots.ts DIRECTORY [PATTERN] [WIDTHS]` after the build takes pictures in light and dark. Look at them at 390, 1440 and 2560 before a page is done. `docs/development.md` has the tests against a real controller; run them after a change of the API or of anything live.
