# Pilot workloads

Sentinel's benchmarks and parity checks use three open-source workload families: GitHub CLI (`cli/cli`) for Go, ripgrep (`BurntSushi/ripgrep`) for Rust and gson (`google/gson`) for Java/Maven. Maintainer-selected mirrors or forks supply the exact revisions and Sentinel pipeline files. Their repository names, namespaces, installation IDs and deployment details stay in private runner configuration; the source labels in public records are anonymized.

The committed pipelines in [`examples/pilots/`](../examples/pilots/) describe the measured Linux lanes. They are workload definitions, not instructions to modify the upstream projects. Changes required for a pilot belong only in an operator-controlled mirror or fork.

## Workflow inventory

The workflow inventory is the parity reference, not a list of engine features to build. [`bench/pilots.json`](../bench/pilots.json) pins one revision of each project.

### cli (Go)

| Workflow | Scope | Sentinel conversion |
|---|---|---|
| `go.yml` `build` | `go mod download`, `go test -race -tags=integration ./...`, `go build ./cmd/gh`, and on Linux `go build -tags=ghdebug ./cmd/gh`; Linux, Windows and macOS rows | The Linux row is the measured `build-linux` lane; Windows requires a Windows worker; macOS remains external |
| `go.yml` `integration-tests` | Attestation command tests with `GH_TOKEN` | External until a scoped token can be delivered as a secret |
| `lint.yml` | golangci-lint, `go mod tidy` check and license notices | A `ci` job with the linter pinned in the image |
| `govulncheck.yml` | Scheduled vulnerability check | External until durable schedules exist |
| `acceptance.yml` | Acceptance tests against live GitHub with an App token | External: requires repository secrets and a live service |
| `codeql.yml` | CodeQL hosted analysis | External |
| Release, triage and repository-automation workflows | Repository maintenance rather than CI checks | External |

### ripgrep (Rust)

| Workflow | Scope | Sentinel conversion |
|---|---|---|
| `ci.yml` `test` | Native Linux toolchains, cross/QEMU targets, macOS and Windows; workspace builds and tests with the declared feature sets | Native Linux builds become `ci` jobs, one image per toolchain; emulation and unsupported operating systems remain external |
| `ci.yml` `wasm`, `rustfmt`, `docs`, `fuzz_testing` | wasm build, formatting, documentation and fuzz-target compilation | Separate `ci` jobs with tools pinned in their images |
| `release.yml` | Tagged release builds | External; pilots do not publish releases |

### gson (Java/Maven)

| Workflow | Scope | Sentinel conversion |
|---|---|---|
| `build.yml` `build` | `mvn verify javadoc:jar` across the declared JDK matrix | One job per JDK image, with the Maven local repository as a scoped cache |
| `build.yml` `build-gson-subset`, `native-image-test`, `verify-reproducible-build` | Subset, GraalVM native-image and reproducibility checks | Separate `ci` jobs where their tools run in a pinned image |
| Android and API compatibility workflows | Compatibility checks | `ci` jobs when containerized; otherwise external |
| OSS-Fuzz, CodeQL and Scorecard workflows | Hosted-service integrations | External |

### Confirming the inventory at the pinned commits

The tables above name `go.yml`, `lint.yml` and `acceptance.yml` (cli), `ci.yml` (ripgrep) and `build.yml` (gson) from reading their files; every other workflow is listed from its file name only (`govulncheck.yml`, `codeql.yml`, `release.yml` and the release, triage, Android, API-compatibility, OSS-Fuzz and Scorecard families). The tables are not yet confirmed against the pinned commits.

## Conversion contract

| Actions mechanism | Sentinel-native replacement |
|---|---|
| `actions/checkout` | Compiled checkout manifest at the pinned revision ([sources](sources.md)) |
| `setup-go`, `setup-java`, `dtolnay/rust-toolchain` | A digest-pinned toolchain image; record the selected version and never silently substitute it |
| Dependency and compiler caches | Sentinel cache classes per [recipes](recipes.md), scoped by tenant, repository, trust and toolchain |
| `strategy.matrix` | The job's `matrix`, one job per cell ([pipeline schema](pipeline-schema.md#matrices)); the committed pilot files state one job per JDK because they pin the lanes that were measured |
| `$GITHUB_OUTPUT`, `$GITHUB_ENV`, `$GITHUB_PATH` | Typed context and declared environment; outputs only when output contracts are implemented |
| `schedule` | Durable schedules; scheduled scopes remain external until then |
| `permissions:`, `GITHUB_TOKEN` | Scoped source credentials with no ambient or publishing token |

Unsupported requirements remain external in the parity matrix rather than being emulated. Pilot needs must be met through images, commands and general contracts, never pilot-specific engine behavior.

## Lanes and gates

[`bench/pilots.json`](../bench/pilots.json) fixes one Linux lane per workload: cli's Ubuntu `build` row, ripgrep's stable `test` row and gson's JDK 17, 21 and 25 `build` rows. It pins the revision, the pipeline, the CPU and memory allocation and the small edit of each lane, and it holds the thresholds of the release gates.

[`bench/pilot.py`](../bench/pilot.py) runs a lane through Sentinel under the `cold`, `warm` or `small-edit` condition, and [`bench/github.py`](../bench/github.py) runs the same lane on a self-hosted GitHub Actions runner on the same host. Both take a fork you control that has the lane's commit. How to run them, the gates and the results are in [performance](performance.md).

Every required test runs on every sample. The cli lane sets `GOFLAGS=-count=1`; Cargo and Maven tests always execute. A sample counts only when every declared job passes. Cold samples include network dependency downloads and must be interpreted with that condition.

Blacksmith is a published comparison, never a gate. GitHub self-hosted baselines and shadow observations are not Blacksmith evidence.

## Performance and parity gates

Measure cold, warm unchanged-source and warm small-edit conditions on identical hardware and source/tool/image revisions. Preserve every race job, CPU target, JDK cell and test filter in converted lanes.

Optimize persistent worker connections and warm caches first, then repeated tool installation, then false dependency edges. Shard only with equivalent assertions and the same total resource budget.

Before cutover, each operator should maintain a parity matrix covering every job, trigger, matrix cell, check name, permission, artifact and exit policy. Run converted lanes in shadow with distinct check names and independent data and resources. Verify cancellation and restart cleanup, missing-artifact failures, tenant isolation and bounded diagnostics. Required checks move only after parity is established; rollback restores the previous workflow and required-check configuration.
