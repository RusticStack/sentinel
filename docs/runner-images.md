# Runner images

What the images of [runner mode](runner-mode.md) contain, how to build them and how to keep them current. A worker names one by digest in `[runner] image`; a tag is refused.

| Image | Built from | For |
|---|---|---|
| Base | [`Containerfile.runner`](../examples/Containerfile.runner) | GitHub's runner, with `bash`, `curl`, `git`, `gzip`, `jq`, `tar` and `unzip` |
| Ubuntu 24.04 | [`Containerfile.runner-ubuntu-2404`](../examples/Containerfile.runner-ubuntu-2404), on the base | Workflows written for `ubuntu-24.04`: common toolchains are there already |
| Guest | [`Containerfile.runner-guest`](../examples/Containerfile.runner-guest), on either | `sandbox = "microvm"`: starts the runner in a microVM, where the worker gives it Docker for `container:`, `services:` and Docker actions |

## Tools in the Ubuntu 24.04 image

GitHub's own image is tens of gigabytes. This one has the part most workflows use:

| Tool | Version | Checksum from |
|---|---|---|
| `node` | `24.24.0` | nodejs.org |
| `node` | `22.24.0` | nodejs.org |
| `go` | `1.27.5` | go.dev |
| `go` | `1.26.12` | go.dev |
| `python` | `3.13.18` | computed from the `actions/python-versions` archive |
| `python` | `3.12.16` | computed from the `actions/python-versions` archive |
| `temurin` | `17.0.21+100000002` | Adoptium |
| `temurin` | `21.0.13+100000002.0.LTS` | Adoptium |
| `temurin` | `25.0.5+100000002.0.LTS` | Adoptium |
| `maven` | `3.9.16` | Apache |
| `rust` | `1.101.0` | rustup, with `clippy` and `rustfmt` |

It also has `build-essential`, `file`, `libssl-dev`, `openssh-client`, `pkg-config`, `xz-utils`, `zip` and `zstd` from Ubuntu. Without a setup action, the newest Node, Go and Python, JDK 17, Maven and Rust are on `PATH`. `setup-go`, `setup-node`, `setup-python` and `setup-java` find the listed versions in `/opt/hostedtoolcache` and download any other.

## What the image leaves out

These commands exist at GitHub but not here. A step that calls one fails with exit code 127 and a message that says so, unless an earlier step installed it:

`ansible`, `ant`, `aws`, `az`, `bazel`, `buildah`, `clang`, `cmake`, `composer`, `docker`, `docker-compose`, `dotnet`, `gcloud`, `gem`, `gh`, `gradle`, `helm`, `kotlin`, `kubectl`, `ninja`, `php`, `pnpm`, `podman`, `pwsh`, `ruby`, `sbt`, `skopeo`, `sudo`, `swift`, `terraform`, `yarn`.

`sudo` cannot be added: the runner is not root. `docker` needs the guest image.

```sh
podman run --rm --entrypoint sentinel-toolset IMAGE list      # tools and versions
podman run --rm --entrypoint sentinel-toolset IMAGE check     # status 1 and what is missing
```

## Build and publish one

```sh
scripts/release/publish-runner-image.sh ghcr.io/acme/sentinel-runner
RUNNER_IMAGE=ubuntu-2404 scripts/release/publish-runner-image.sh ghcr.io/acme/sentinel-runner-ubuntu-2404
```

The script builds the image, checks it, pushes it and prints the line for `worker.toml`. `PUBLISH=0` only builds and checks. `RUNNER_IMAGE=guest` makes the guest image on top of the one with toolchains. Build on each architecture you serve; each has its own tag and digest. The arm64 variant builds and passes the check of its tools, and has not run a job yet.

## Keep it current

GitHub stops giving jobs to a runner whose version is more than 30 days behind. Nothing in Sentinel checks that, so a new image is a monthly task: raise the runner's version and checksum in `Containerfile.runner`, build, and put the new digest into `worker.toml`. The image label `io.sentinel.runner.version` says which version one has. A runner may update itself during a job, but the next job starts from the pinned image again.

To add or raise a tool, change its row in [`toolset.tsv`](../examples/runner/toolset.tsv), checksum included, and the table above. `scripts/release/check-runner-toolset.sh` fails when the two differ. `runner-image.yml` rebuilds the image every week and on every change to it; it publishes only when the repository variable `RUNNER_IMAGE_REPOSITORY` says where.
