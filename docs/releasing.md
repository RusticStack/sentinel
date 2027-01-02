# Releasing

For whoever builds a release, and for whoever wants to check one. There has been no release yet.

## What a release contains

| Archive | Contents |
|---|---|
| `sentinel-VERSION-ARCH-linux-server.tar.gz` | the controller, which [installs itself](deployment.md#install-the-controller); in `web/` the web interface with the Node that runs it; its service files and examples; and in `workers/` the worker packages it hands to machines that join |
| `sentinel-VERSION-ARCH-linux-worker.tar.gz` | the worker, the static first process of its sandboxes and its service file; on x86_64 also [`microvm/`](#microvm-assets) |
| `sentinel-VERSION-ARCH-linux-cli.tar.gz` | the command line alone |
| `sentinel-VERSION-x86_64-windows-cli.zip` | the command line for Windows |
| `SHA256SUMS`, `release-manifest.json` | the digests, for people and for programs |
| `release-manifest.json.sig` | the [signature](#the-signature) of the manifest, for which installations take the release |

`ARCH` is `x86_64` or `aarch64`. The packages are different binaries: a worker's machine carries no controller code. Every archive has `LICENSE`, `THIRD-PARTY-LICENSES.md` and a `BUILD-INFO` with the version, commit and compiler.

## Make a release

A tag `v0.1.0` starts [`release.yml`](../.github/workflows/release.yml). It builds the packages of both architectures and the Windows command line, puts them together, attests where they were built, waits for a person to let the manifest be [signed](#the-signature), and leaves a **draft** on GitHub. Installations [update themselves](upgrades.md#updates-from-github) to what is published: the newest release that is no pre-release. The packages are not public until somebody publishes the draft. The [runner images](runner-images.md), the one with toolchains for both architectures and the one for microVMs for x86_64, are pushed to `ghcr.io` when everything else is built, and the draft names their digests; GitHub makes a new package private, so its owner has to make the first ones public.

1. Write `docs/releases/0.1.0.md`: the text of the release, the same for its candidates.
2. See that every migration is [frozen](#install-a-build-of-your-own).
3. `scripts/release/set-version.sh 0.1.0` writes the version everywhere it stands. Merge that to `main` and wait for CI, which the tag asks for.
4. [Build](#build) the packages by hand and [qualify](#qualify-a-release) them.
5. Push the tag of a candidate first, such as `v0.1.0-rc.1`, and publish it as the pre-release it is. Take it to one installation with `sudo sentinel server update --version 0.1.0-rc.1`. Then push the tag, look at the draft, and publish it.
6. `scripts/release/set-version.sh 0.2.0-dev`.

A version with a dash becomes a pre-release. To repeat a release that failed, run the failed jobs again; to change it, delete the draft and the tag.

## The signature

`release-manifest.json.sig` is an Ed25519 signature over the bytes of `release-manifest.json`, in base64 on one line. The public keys stand in [`crates/sentinel/src/update/keys.txt`](../crates/sentinel/src/update/keys.txt) and are compiled into the program. An installation takes a release only if one of the keys in the program it runs has signed it.

The private key is the secret `RELEASE_SIGNING_KEY` of the GitHub environment `release`. Only the job `sign` of the release workflow has it. That job takes the tagged commit and the finished packages, checks them against each other, and runs neither an action nor anything that was built. It stops when the secret is missing, or when its public half is not among the keys of the release.

The manifest states the day of its commit as `date`, and the page of updates and `sentinel server update --check` show it. Who can only keep an installation from seeing newer releases cannot make the old one look new.

### Make the first key

1. In the repository's settings make the environment `release`, let only tags that match `v*` use it, and name a required reviewer. GitHub runs the workflow as it stands in the tagged commit, so whoever may push such a tag could change `release.yml` there and read the key. The reviewer looks at that commit before the job gets it.
2. Make a ruleset for tags that match `v*`, and let only those who release create, move and delete them. Both are needed: the ruleset keeps others from asking, and the review notices when the account of one who may is used by somebody else.
3. `scripts/release/signing-key.sh new /dev/shm/release.pem` makes a key and prints its public half. Store the file as the secret, as it says, keep a copy where only you can read it, and delete the file.
4. Add the public half as a line to `keys.txt`, and merge that before the tag.

### Replace it

1. Make a new key, and keep the old one.
2. Add the public half of the new one to `keys.txt` and release. The old key still signs, so every installation takes this release and knows both from then on.
3. Store the new key as the secret. The releases after that are signed with it.
4. Take the old line out of `keys.txt` with a later release. An installation that skipped the one of step 2 does not know the new key: it has to take that one first, with `sudo sentinel server update --version`.

If the private key may be known to somebody else, do all four at once: release step 2, then steps 3 and 4 with the next. Until an installation has that one, whoever has the key and can publish in the repository can give it a program.

## Build

The same by hand, from a clean checkout of the release commit, on one x86_64 and one arm64 Linux machine, because the Linux programs are not cross-compiled:

```sh
rustup target add "$(uname -m)-unknown-linux-musl" x86_64-pc-windows-msvc
scripts/release/package.sh build --out dist
```

`scripts/release/package.sh fetch-assets` once before that puts the pinned Node and, on x86_64, the [microVM assets](#microvm-assets) in place; for Windows jobs it also needs [Microsoft's libraries](#the-agent-for-windows-jobs). The web interface is built with pnpm and Go. The programs need the glibc of the machine that built them or a newer one, and at least 2.39, so build on the oldest distribution they have to run on. For a test build, `--allow-dirty`, `--skip-microvm` and `--skip-web` leave requirements out; `sentinel server install` refuses a package without the web interface. On Windows:

```powershell
scripts\release\package.ps1 -Out dist
```

Then copy all archives into one directory and, in a checkout of the same commit:

```sh
scripts/release/package.sh assemble --out dist   # puts the workers into the server packages and writes the digests
scripts/release/package.sh verify --out dist
```

`verify` checks the digests, that every expected file is there, that each package was built from the manifest's commit, and that the Linux binaries of this architecture start.

The same binaries always give the same archive. The binaries themselves are not claimed to be reproducible.

### The agent for Windows jobs

A worker for [Windows jobs](windows-jobs.md) carries `sentinel-agent.exe`. It is built on Linux together with the other packages, so nobody needs a Windows to begin: the package comes first, and with the agent in it `sentinel-worker windows-image` makes the first Windows. The compiler and the linker are Rust's own. What Rust does not have are Microsoft's libraries: the C runtime that is linked into the program, and those that name the functions of Windows. Read Microsoft's terms for the [Build Tools for Visual Studio 2022](https://go.microsoft.com/fwlink/?LinkId=2179911) and the [Windows SDK](https://aka.ms/WinSDKLicenseURL). If you accept them:

```sh
rustup target add x86_64-pc-windows-msvc
scripts/release/package.sh fetch-assets --accept-microsoft-terms
scripts/release/package.sh build --out dist
```

That downloads two archives of about 50 MB each from Microsoft, whose digests are in [`pins.env`](../scripts/release/pins.env). They stay in the assets and are in no package. Without them `build` says that there is no agent for Windows jobs, and everything else is built.

The agent and the worker have to be of one commit. In one `build` they are; `assemble` refuses a `sentinel-VERSION-x86_64-windows-agent.zip` of another. The time and the place of a build are not in the file: the same commit, compiler and libraries give the same bytes.

## Install a build of your own

Without a release, the packages come from a commit. On a Linux machine with Rust, pnpm, Go and rootless Podman:

```sh
git clone <repository> sentinel && cd sentinel
rustup target add "$(uname -m)-unknown-linux-musl"
scripts/release/package.sh fetch-assets        # once; builds the guest kernel in a container, which takes some minutes
                                               # for Windows jobs with --accept-microsoft-terms
scripts/release/package.sh build --out dist
scp dist/sentinel-*-linux-server.tar.gz ci.example.com:
```

That one file is the whole installation: the controller, the web interface with its Node, and the worker package that machines download when they join. From here on it is [onboarding](onboarding.md), step 1. The packages serve the architecture they were built on. For workers of the other one, build there too and `assemble` first, as above.

For [Windows jobs](windows-jobs.md) the worker also needs [an agent for Windows](#the-agent-for-windows-jobs), which the same build makes once it has Microsoft's libraries.

[Runner mode](runner-mode.md) needs an image as well, which every worker pulls by its digest: [build and publish one](runner-images.md#build-and-publish-one).

To update, name a directory for [backups](operate.md#back-up) and see that there is one, build again from the newer commit, and copy the package over:

```sh
tar -xzf sentinel-*-linux-server.tar.gz --one-top-level=new --strip-components=1
sudo new/bin/sentinel server upgrade           # on the controller
sudo sentinel-worker upgrade                   # then on each worker
```

Two builds may have the same version; the installer tells them apart by their content. Nothing of the configuration, the accounts or the data is touched, and [a build that does not come up is taken back](upgrades.md).

**A changed schema.** Schema changes are [appended as migrations](compatibility.md#rules). An upgrade to a build in which a migration is not the one that made the database refuses with `made by a development build whose schema 1 is not the one this build has`, and the old build goes on with all its data. So each new migration is frozen in one commit before a build with it is installed anywhere:

1. `cargo nextest run --all-features -p sentinel-store --no-capture no_migration_that_made` prints the hashes: put them into `FROZEN` in `sentinel-store/src/schema.rs`.
2. `cargo nextest run --all-features -p sentinel-store --run-ignored only write_a_filled_database` writes `tests/filled/NNN.sql`. Commit it, and never write it again.

## Qualify a release

`scripts/qualify/qualify.sh` runs the tests that answer the questions of a release, from the packages where it can, and writes one verdict. Run it on a verification host as the account with rootless Podman, from a checkout under `/var/tmp`:

```sh
mkdir -p /var/tmp/q/pkg
for p in server worker; do tar -xzf dist/sentinel-*-x86_64-linux-$p.tar.gz -C /var/tmp/q/pkg; done
scripts/qualify/qualify.sh --out /var/tmp/q/record --dist dist \
  --server-pkg /var/tmp/q/pkg/sentinel-VERSION-x86_64-linux-server \
  --worker-pkg /var/tmp/q/pkg/sentinel-VERSION-x86_64-linux-worker
```

| Verdict | Exit | Meaning |
|---|---|---|
| `PASS` | 0 | every stage ran and passed |
| `FAIL` | 1 | a stage failed; its log is in the record |
| `INCOMPLETE` | 3 | a stage was skipped or not chosen, so this does not qualify anything |
| postponed | 4 | the machine was busy and nothing ran |

`--list` names the stages, `--only a,b` runs some of them. A pass covers one machine with containers. It says nothing about microVMs, runner mode, several machines, Windows or speed; the [release gates](performance.md#release-gates) are separate.

### On fresh machines

The installers are proven on virtual machines that start from a distribution's own cloud image, with systemd, a kernel and packages of their own:

```sh
scripts/verify/on-host.sh -H kvm NAME 'scripts/verify/install-proof.py packages ../proof && scripts/verify/install-proof.py run ../proof'
```

It builds packages of this checkout, of later releases that it signs and serves itself, of a next build with another migration, and of builds whose migration fails. Then it follows [onboarding](onboarding.md) with them: a controller, a worker from the pasted command, a real project whose dependencies come from the public registry, both kinds of isolation, a reboot, upgrades that work and that do not, [updates](upgrades.md#updates-from-github) that somebody asks for on the page, rollback and removal. It needs rootless Podman and `/dev/kvm`, no root, and network. `--distro` picks distributions, `--proxy nginx` puts the controller behind a server that has ports 80 and 443 already, `--only` picks steps, `--tcg` goes without KVM. The transcript, the consoles and the minutes to the first green run are in `../proof/record`. Caddy uses its own authority there, so obtaining a public certificate is not covered, and neither is what a browser shows.

## Verifying a download

```sh
sha256sum --check --ignore-missing --strict SHA256SUMS
```

```powershell
(Get-FileHash .\sentinel-VERSION-x86_64-windows-cli.zip -Algorithm SHA256).Hash.ToLower()   # compare with its line in SHA256SUMS
```

This finds a damaged file, but not one that somebody replaced together with its sum. For that, ask GitHub whether the release workflow of this repository built the file:

```sh
gh attestation verify sentinel-VERSION-x86_64-linux-server.tar.gz --repo RusticStack/sentinel
```

The [signature](#the-signature) of the manifest is the one installations check. By hand, with the line of `keys.txt` as `KEY`:

```sh
(printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00'; echo "$KEY" | base64 -d) >key.der
base64 -d release-manifest.json.sig >manifest.sig
openssl pkeyutl -verify -rawin -pubin -keyform DER -inkey key.der -in release-manifest.json -sigfile manifest.sig
```

The worker packages inside a server package are the ones that the release also lists by themselves.

### The release manifest

`release-manifest.json` holds the same digests for programs. Its `schema` is `sentinel.release/1`; `date` is the day of the commit in UTC; `artifacts` lists the archives and `helpers` the third-party programs inside them, each with version, licence, source and digest. A reader refuses a schema it does not know. To check a set of archives against it and against the pinned helpers:

```sh
python3 -I scripts/release/verify-manifest.py dist/release-manifest.json --dir dist --pins scripts/release/pins.env
```

## microVM assets

The x86_64 worker package carries in `microvm/` what virtual machines need. The installer sets the keys of `[microvm]` on a machine with KVM; those of `[microvm.windows]` are [the operator's](windows-jobs.md):

| File | Key |
|---|---|
| `firecracker`, unchanged from its project | `[microvm] firecracker` |
| `vmlinux`, the guest's kernel | `[microvm] kernel` |
| `cloud-hypervisor`, the release of its project with [one byte changed](../scripts/release/pins.env) | `[microvm.windows] cloud_hypervisor` |
| `CLOUDHV.fd`, its firmware, unchanged from its project | `[microvm.windows] firmware` |
| `sentinel-agent.exe`, [built from this repository](#the-agent-for-windows-jobs) | `[microvm.windows] agent` |

The arm64 package has none: the guest kernel is configured for x86_64 only. `sentinel worker --check` says `microvm=ready` or names everything that is missing.

To build them:

```sh
scripts/release/package.sh fetch-assets --assets assets   # downloads what is not built here, checks it, and builds the kernel in a container
scripts/release/package.sh build --out dist --assets assets
```

`build` refuses a file whose digest is not in [`pins.env`](../scripts/release/pins.env). Another compiler can give the kernel another digest. A new version of either means: build it, compare Firecracker's checksum with the one its project publishes, and commit the new pins.

The kernel is under the GPL 2.0. The package therefore includes its configuration, the build script and, in `SOURCES.md`, where the source is and an offer to send it.

## Dependency and license inventory

`THIRD-PARTY-LICENSES.md` lists every crate in the release and every licence text. It is generated; do not edit it.

```sh
scripts/release/check-inventory.sh          # the policy, and whether the list is current
scripts/release/check-inventory.sh --write  # write the list again after a change of dependencies
cargo advisories                            # known vulnerabilities
```

These need `cargo-deny` and `cargo-about` in the versions that [CI](../.github/workflows/ci.yml) names, since the list is compared byte for byte. `deny.toml` allows permissive licences, crates.io only, one version of each crate and no wildcard versions. Another licence is a person's decision and is added, with the reason, to `deny.toml` and `about.toml`. An advisory that cannot be fixed yet is listed in `deny.toml` with the reason and with what will remove it, and fails the check again 90 days after it was published.

### Bundled binaries

Firecracker (Apache-2.0), Cloud Hypervisor (Apache-2.0 and BSD-3-Clause) and its firmware (BSD-2-Clause-Patent), Node (MIT and the licences of its parts, in `web/NODE-LICENSE`) and the Linux kernel (GPL-2.0-only) are the only programs in a release that are not built from this repository. A new one needs its pin in `pins.env`, an entry in the manifest's `helpers` and a line here.
