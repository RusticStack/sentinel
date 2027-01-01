# Open work

What stands between this tree and a first release, most important first. Finished work is not listed: it is in the Git history. Larger things nobody has planned are in [ideas](docs/ideas.md).

## Release gates

The four gates and their latest results are in [performance](docs/performance.md#release-gates).

- [ ] **Against a GitHub runner** on the same host: record a current series. Needs GitHub runners on the verification host.
- [ ] **Right verdicts** for 500 jobs on three machines. On one host with three workers it passes, in containers and in microVMs.

## Under way

- [ ] An installation that updates itself from the releases of this repository, signed by the release workflow.
- [ ] Taking over the secrets that a repository has in GitHub Actions.
- [ ] A new version of an activated Windows image without another activation: updates and tools go into a copy of it, which then takes its place.
- [ ] A controller and a worker without a job that wake less than once a second.
- [ ] MicroVMs for jobs with a Docker engine: their caches are still copied into the guest, which takes minutes for large ones.

## To prove outside the tests

- [ ] Runner mode with a real private GitHub repository ([what it has to show](docs/runner-mode.md)).
- [ ] The release workflow on GitHub, with a release candidate.
- [ ] A backup and restore of 100 GiB.

## Before the release

- [ ] Split the largest modules of the worker link and the store.
- [ ] Release qualification on a disposable machine ([how](docs/releasing.md#qualify-a-release)).

## Later

- Runner mode: start guests from a snapshot, and measure from GitHub's event to the job against GitHub's own runners.
- Git fixtures for GitLab over HTTPS and Forgejo over SSH, and newer versions of all of them. The pinned ones are old (Gitea 1.27.3, Forgejo 17.0.2, GitLab 18.3.2). They need a machine where rootless Podman can make a bridge network: under `on-host.sh` pasta may not write its PID file there.
- A power cut in the middle of a backup, tested the way the log is.
- The Windows CLI and the agent tested on Windows by this repository's own pipeline.
- Directory symlinks in the checkout of a Windows job.
