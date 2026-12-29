# Open work

What stands between this tree and a first release, most important first. Finished work is not listed: it is in the Git history. Larger things nobody has planned are in [ideas](docs/ideas.md).

## Release gates

The four gates and their latest results are in [performance](docs/performance.md#release-gates).

- [ ] **Against a GitHub runner** on the same host: record a current series. Needs GitHub runners on the verification host.
- [ ] **Right verdicts** for 500 jobs on three machines. On one host with three workers it passes, in containers and in microVMs.

## Under way

- [ ] A job that waits until somebody approves it, and secrets only an approved job gets.
- [ ] One check name for several runs on one commit: none of them may look better than the worst that counts.
- [ ] The state of a repository by pipeline and trigger, so that a nightly run or a push that starts other pipelines does not hide a failure.
- [ ] Jobs with little memory that write large files are killed on Linux 7.0 (Ubuntu 26.04), not on 6.8.

## To prove outside the tests

- [ ] The real GitHub: Apps, tokens, checks of other Apps, and a branch that requires Sentinel's check. The tests use its published examples.
- [ ] Runner mode with a real private GitHub repository ([what it has to show](docs/runner-mode.md)).
- [ ] The installers on arm64, and with Podman 6.
- [ ] The release workflow on GitHub, with a release candidate.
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
