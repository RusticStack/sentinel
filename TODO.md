# Open work

What stands between this tree and a first release, most important first. Finished work is not listed: it is in the Git history. Larger things nobody has planned are in [ideas](docs/ideas.md).

## Release gates

The four gates and their latest results are in [performance](docs/performance.md#release-gates).

- [ ] **Engine overhead** at most 4 s at p95 on every pilot lane. Under way: the verdict leaves before cleanup, caches stop being copied whole, Go's test cache carries over between jobs.
- [ ] **Against a GitHub runner** on the same host: record a current series. Needs GitHub runners on the verification host.
- [ ] **Right verdicts** for 500 jobs on three real machines under faults. Rehearsed on one host.
- [ ] **First run in 30 minutes** from a fresh machine, by the onboarding guide.

## Under way

- [ ] The web interface on its new design.
- [ ] Organizations on one deployment cannot notice each other: a GitHub App for each, shares of a worker, and a test that compares what one sees with and without the other.
- [ ] A worker is added with one command, and it is asked whether its jobs may use the network.
- [ ] Jobs lost to an infrastructure fault run again by themselves.

## To prove outside the tests

- [ ] Runner mode with a real private GitHub repository ([what it has to show](docs/runner-mode.md)).
- [ ] The worker installer on real machines: install, reboot, upgrade, uninstall, on x86_64 and arm64.
- [ ] MicroVM start times and capacity, and the pilot lanes in microVMs beside containers.
- [ ] A backup and restore of 100 GiB.

## Before the release

- [ ] A file system of a fixed size for the data of jobs, set up by the installer, so that they cannot fill the machine.
- [ ] Split the largest modules of the worker link and the store.
- [ ] Release qualification on a disposable machine ([how](docs/releasing.md#qualify-a-release)).
- [ ] Polling a generic Git repository: find out why a run once kept retrying `source_unreachable` for a commit that could be fetched by hand (`scripts/git-fixtures/controller-run.sh` sets the scene).

## Later

- Runner mode: start guests from a snapshot, and measure from GitHub's event to the job against GitHub's own runners.
- Signed releases.
- Git fixtures for GitLab over HTTPS and Forgejo over SSH, and newer versions of all of them. The pinned ones are old (Gitea 1.27.3, Forgejo 17.0.2, GitLab 18.3.2). They need a machine where rootless Podman can make a bridge network: under `on-host.sh` pasta may not write its PID file there.
- A power cut in the middle of a backup, tested the way the log is.
- The Windows CLI tested on Windows.
