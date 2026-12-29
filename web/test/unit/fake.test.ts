import assert from "node:assert/strict";
import { test } from "node:test";
import { type World, world } from "../fake/data.ts";
import { arrange, type Office, office } from "../fake/office.ts";
import { hostOf, ownPart, wholeWorker } from "../fake/reads.ts";
import { ninety } from "../fake/ninety.ts";
import { uglify } from "../fake/ugly.ts";

/** What a fake shows that cannot happen hides what does. */
const SCENES: Record<string, (state: World, books: Office) => void> = {
  plain: () => {},
  everything: (state, books) => arrange(state, books, { platform: true, everything: true }),
  ugly: (state, books) => uglify(state, books),
  ninety: (state, books) => ninety(state, books),
};

for (const [name, change] of Object.entries(SCENES)) {
  test(`every job that runs has a worker with room for it: ${name}`, () => {
    const [state, books] = [world(), office()];
    change(state, books);
    const running = [...state.runs.values()].flatMap(({ run }) => run.jobs.filter(({ timestamps }) => timestamps.leased_ms && !timestamps.terminal_ms).map(() => run.repository.tenant));
    const whole = books.workers.map((worker) => wholeWorker(state, books, worker));
    // What a worker is said to have run belongs to no job of a run.
    const said = Object.values(books.ran).flat().filter(({ to_ms }) => to_ms === null).length;
    const elsewhere = Object.values(books.elsewhere).flat().length;
    assert.equal(whole.reduce((sum, { held_attempts }) => sum + held_attempts, 0), running.length + said + elsewhere);
    for (const [i, { name, connected, held, held_attempts, capacity }] of whole.entries()) {
      assert.equal(held.cpu_millis > 0, held_attempts > 0, name);
      if (!connected) assert.equal(held_attempts, 0, name);
      if (capacity) assert.ok(held.cpu_millis <= capacity.cpu_millis && held.memory_bytes <= capacity.memory_bytes, name);
      const record = hostOf(state, books, books.hosts.find(({ id }) => id === books.workers[i]!.id)!);
      if (capacity) assert.equal(record.host.reserved!.cpu_millis, held.cpu_millis, name);
      // What each organization is told adds up to the whole without the jobs of others.
      const parts = Object.keys(state.repositories).map((slug) => ownPart(state, books, books.workers[i]!, slug).held_attempts);
      assert.equal(parts.reduce((sum, part) => sum + part, 0), held_attempts - (books.elsewhere[books.workers[i]!.id]?.length ?? 0), name);
    }
  });
}
