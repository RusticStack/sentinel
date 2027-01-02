# Caches

For people who write pipelines. A cache carries files from one job to the next, so that a job does not download or build again what it already had. It lives on the worker, so using one costs no network.

```yaml
jobs:
  test:
    image: docker.io/library/rust@sha256:<digest>
    cache:
      - {name: cargo, class: downloads, key: "cargo-${{ hash_files('Cargo.lock') }}", paths: [/usr/local/cargo]}
      - {name: target, class: compiler, key: "cc-normal-${{ hash_files('Cargo.lock') }}", paths: [/workspace-target]}
    env: {CARGO_HOME: /usr/local/cargo, CARGO_TARGET_DIR: /workspace-target}
```

[Recipes](recipes.md) has complete examples for Go, Rust, npm, pnpm, Bun, Python, Maven and Gradle.

## Pick a class

The class says when old content may be used. The part of the key before its last `-` is the **stem**.

| `class` | Used when | For |
|---|---|---|
| `downloads` | The stem is the same | What a tool downloaded and checks by itself: `GOMODCACHE`, `CARGO_HOME`, the npm cache |
| `compiler` | The stem is the same | What a compiler wrote and updates by itself: `GOCACHE`, Cargo's `target` |
| `dependencies` (default) | The whole key is the same, and so are the image and the paths | An installed set that nobody checks again: `node_modules`, `.venv`, `vendor` |

Nothing that is built from the checkout belongs in a `downloads` cache, see [recipes](recipes.md#toolchains).

So with `downloads` and `compiler`, a changed lock file still finds the last content, and the tool brings it up to date. With `dependencies` it starts empty.

- Put what changes last in the key, once: `cc-normal-${{ hash_files('Cargo.lock') }}`.
- Builds that must not mix need different stems: `cc-normal-`, `cc-race-`, `cc-coverage-`.
- Caches never cross architectures or images. A new image digest starts empty.
- A path is absolute, or relative to the workspace. It always exists and is writable, also when the cache was empty.
- A job may have eight caches.

## What happens in a job

Before the first step the worker puts the cached files in place. Once the job has its result, it stores what is new; the result does not wait for that. The job works on its own version, so jobs that run at the same time do not disturb each other.

| The job | Stores |
|---|---|
| Passed | Every cache that changed |
| Failed in a command | `downloads` and `compiler`. A half-finished `dependencies` would later count as complete |
| Timed out, was canceled or lost its machine | Nothing |

If two jobs store the same cache at the same time, one wins and the other's changes are left out. Any problem with a cache means that the job builds from nothing. It never fails a job, and it never skips a step: tests run even if everything else was cached.

**Files keep their times.** Files that came out of a cache, and sources that did not change, have the times they had when the cache was made. Tools that compare times, such as Cargo, Maven and make, therefore rebuild only what changed. A source that did change is always newer than everything that was restored, by at least a full second for tools that compare no finer; after a job that built at the same time, a job may wait up to 3 seconds for that. A source that the job itself changed counts as new in the next one. 

**Jobs that share a cache keep their own version of it.** A job whose compiler output comes back also gets the version of the other caches that this output was built beside, even if other jobs have stored newer ones or the lock file has changed since; what is missing in it, the tool downloads. So what one job adds does not make another build again. Every other job gets the newest version. Versions share the files that are the same in them, and up to 16 are kept beside the newest and those that running jobs use, the least recently used going first. If a job's own version is gone, it gets the newest: all of it then counts as new for that output, so everything is built once, and it is copied once to get its time. The copy stays beside the cache for the jobs after that, needs as much room again and counts towards the size of the caches. There are at most two of them for one cache, and the one not used for longest makes room for a new one.

**A cache comes back whole or not at all.** Files, empty directories and symbolic links come back with their names, contents, permissions and times, and a link leads where it led. If one thing cannot be kept, the cache is not stored and has `incomplete`: a build that finds the rest of a tree mostly takes the missing part for something that never was there, and passes without it. That happens with a name or a link target that is not UTF-8, a path of more than about 2,000 bytes, more than 60 directories inside each other, a file that changes while it is stored, and a path of the cache that the job made a link or a file.

These do not come back, and the cache is stored without them:

- The owner, the access and change times and the number of a file. Git notices that and compares contents again; its `status` is right. The data directory of a Docker or BuildKit daemon is useless without the owners: [let it write its layers out](recipes.md#docker-layers) instead.
- Sockets, pipes and devices. Only the [result of a job](#reuse-the-result-of-a-whole-job) is not stored with one.
- That several names are one file. In a copy each can be a file of its own.
- In a [Windows job](windows-jobs.md) the hidden attribute, alternate data streams and permissions other than read-only. A junction comes back as a symbolic link.

A link can lead out of the cache, for example from a `.venv` to the image's Python. Only the link is kept then. Give what it leads to the same paths, or make it before you use the cache.

A checkout that your script makes can be in a cache. Sentinel does not bring it up to date: fetch and check out the commit you want in every job, and have `git status` fail the job when something is changed. A script that only compares `HEAD` builds whatever files are there.

## Who shares a cache

A cache belongs to one repository. Within it, three groups never see each other's content, so that a pull request cannot plant files in a release build:

| Group | Runs |
|---|---|
| Protected | Pushes and tags on refs that the repository's settings name exactly, without `*` |
| Pull requests | Pull requests |
| Unprotected | Everything else: started by hand or by a schedule, and branches that only a `*` allows |

Name the default branch exactly in the repository's [allowed refs](sources.md), for example `refs/heads/main` beside `refs/heads/*`. Otherwise its builds share caches with every branch.

## On another worker

Each machine keeps the caches of its own jobs. The first job of a repository on a machine is cold; after that the machine has caches of its own. When a new lock file then gives a cache a new key, the machine that builds it first sends the controller a copy, and the others fetch that instead of starting cold.

The controller takes a copy when another machine lacks what was stored and has used the same cache within the last 7 days: the same repository, trust, class, name, image and architecture. A machine that is drained, removed or away for more than a day does not count. A `dependencies` cache is copied once for each key, any other at most once an hour, and of one organization at most 36 GiB an hour. Which machine uses what is kept in the controller's memory: after a restart it takes no copy for a machine until that machine has stored the cache or looked for it again, so one more job there may be cold.

The controller writes copies at 20 MB a second, all together, so that other programs on its disk do not notice; the job that stored the cache is long done by then. A cache that takes longer than 10 minutes at that speed, more than 12 GB, is not copied. Fetching copies may take a tenth of the time the job usually takes, or took lately when it has not passed often enough to say, but at least 5 seconds and at most 60; for a job that never ran it is 15. It is never more than a quarter of the job's timeout. After the first second the worker gives up a copy that will not be there by then, and the job starts without. What it has of the copy it keeps: a later job that needs the same one goes on from there. The controller sends each worker 4 copies at once. Further jobs wait for their turn within that time, and the next one is always for the organization that has the fewest under way. Nothing needs to be set up. The copies count towards nobody's quota but are the first thing to go when an organization reaches its own.

## Reuse the result of a whole job

A job can be skipped if nothing it depends on has changed:

```yaml
    reuse:
      inputs: [Cargo.toml, Cargo.lock, "src/**.rs"]
      paths: [target/release]
```

When a job with the same inputs, image, commands, environment and isolation has passed on this worker before, the job passes at once and gets the `paths` from then. The run says which result it used. Nothing is reused unless a job says so. An input you forget to name is an input Sentinel does not know about, so list them all.

It cannot be combined with things a key does not cover, such as secrets, conditions, outputs or files from other jobs ([reference](pipeline-schema.md#task-results)). Every rerun, and a run started with **fresh**, runs everything.

## See whether it helps

The run's page and `sentinel cache show` list each cache of a job: whether it was found, how long it took, how much it held, and why it was not used.

| Reason | |
|---|---|
| `absent` | There was none yet, or it was removed |
| `wrong_key` | The key changed, or for `downloads` and `compiler` the stem |
| `incompatible` | The lock file, tool or paths are different |
| `wrong_toolchain`, `wrong_platform` | Another image or architecture |
| `wrong_trust` | It belongs to another of the three groups |
| `corrupt`, `unsealed` | It was damaged or incomplete, and is replaced |
| `too_slow` | The controller's copy would not have been there in time, see [above](#on-another-worker) |
| `no_space` | The worker's disk had no room for the controller's copy |
| `unavailable` | It could not be read, or the connection to the controller broke |

A cache is stored after the job has its verdict. A job that `needs` that one on the same worker waits until its caches are stored, at most 10 minutes for all of them together; then it starts with what was stored before, or without. Any other job that finds no cache while the first is still being stored waits too, but no longer than a quarter of the time the steps of the storing job took: past that the wait could cost more than the cache saves.

A job gives back its cores with the verdict, and its memory and disk when its caches are stored and its workspace is gone. A microVM that hands its caches over uses only the processor time that running jobs leave; storing them can take up to one core for each job that is being put away. A cache has 3 minutes plus one second for every 20 MB, and everything a job leaves has 30 minutes, the small caches first. One that takes longer is not stored, and for 6 hours the worker does not try it again; `sentinel cache show` then has `too_slow` for it. A faster disk helps, or a smaller cache.

The run's page and `sentinel cache show` say why a cache was not stored:

| Not stored | |
|---|---|
| `too_slow` | See above |
| `too_large`, `too_many_files` | More than one cache may have, or more than fits on the job's disk |
| `no_space` | The worker's disk is full |
| `incomplete` | It held something that [cannot be kept](#what-happens-in-a-job) |
| `unreadable`, `not_copied` | A file could not be read in the microVM, or not be made on the worker. Such a cache is left out whole, because half of one would pass for a whole one |
| `vm_lost` | The microVM stopped answering while it was copied |
| `cache_changed` | On the worker a file of a cache that the job was shown is no longer what was stored, so the job's caches are not trusted. The next job starts without them |
| `behind_another` | A cache of the same job that is copied before it failed; that one has the reason |
| `failed` | Something else; the line `cache_published` in the worker's log has more, as it has for all of these |

If the worker stops while it stores a cache, that cache is not kept and the verdict stands. The same goes for a microVM job that leaves a process which cannot be ended: the job's page then says that its caches are not stored.

A cache marked **costly** took longer to restore than it saved. That happens with many small files that install quickly: a `node_modules` beside an npm cache is often not worth it. Keep only the download cache then.

A worker keeps its caches within a fifth of its disk (1 to 50 GiB) and drops those unused for 14 days, the least recently used first. One cache may take a quarter of that.
