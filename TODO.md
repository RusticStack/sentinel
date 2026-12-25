# Open work

What stands between this tree and a first release, most important first. Finished work is not listed: it is in the Git history. Ideas nobody has started are in the [backlog](docs/backlog.md).

## Release gates

The four gates and their latest results are in [performance](docs/performance.md#release-gates).

- [ ] **Engine overhead** at most 4 s at p95 on every pilot lane. Under way: the verdict leaves before cleanup, caches stop being copied whole, Go's test cache carries over between jobs.
- [ ] **Against a GitHub runner** on the same host: record a current series. Needs GitHub runners on the verification host.
- [ ] **Right verdicts** for 500 jobs on three real machines under faults. Rehearsed on one host.
- [ ] **First run in 30 minutes** from a fresh machine, by the onboarding guide.

## Under way

- [ ] The web interface on its new design.
- [ ] Every stored and sent format at version 1, with one database baseline.
- [ ] Administration through the running controller, supervised parts, and one command that installs the server.
- [ ] Repositories added from the interface, a first pipeline suggested, image tags resolved to digests.
- [ ] Jobs lost to an infrastructure fault run again by themselves.

## To prove outside the tests

- [ ] Runner mode with a real private GitHub repository ([what it has to show](docs/runner-mode.md#not-proven-yet)).
- [ ] The worker installer on real machines: install, reboot, upgrade, uninstall, on x86_64 and arm64.
- [ ] MicroVM start times and capacity, and the pilot lanes in microVMs beside containers.
- [ ] A backup and restore of 100 GiB, and what an idle controller and worker use.

## Before the release

- [ ] Documentation: one page per kind of reader, and a short architecture page in place of [plan.md](plan.md).
- [ ] Split the largest modules of the worker link and the store.
- [ ] Release qualification on a disposable machine ([qualification](docs/qualification.md)).
