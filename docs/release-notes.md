# Release notes: v0.1 (draft)

**Status: draft, not published.** This page is prepared ahead of the release and is published only together with the final release-qualification record. Nothing here is a release claim. Until the release gates close, [Open blockers](#open-blockers) is the part of this page that matters most. Sections whose content does not exist yet are kept as headed gaps marked **To fill**; a gap is filled from a committed record or stays a gap, never from an estimate.

## What v0.1 is

A self-hosted, Rust CI engine with a controller (`sentinel server`), workers (`sentinel worker`) and a command-line client (`sentinel`). v0.1 supports **native pipelines** (`.sentinel.yml`) on **Linux workers running rootless Podman**, on x86_64 and arm64. GitHub Actions runner mode, microVM execution and Windows workers are not part of the v0.1 support set; their real state is listed [below](#support-matrix) and, in full, in [support limits](support-limits.md). The path from an empty host to a first run is [onboarding](onboarding.md).

## Support matrix

| Area | State | Evidence and limits |
|---|---|---|
| Native pipelines, Linux, rootless Podman worker | Supported target. Verified on the x86_64 and arm64 Linux verification hosts for the pieces named in [releasing](releasing.md#verification-record) (packages, units, container, local operation) | End-to-end release qualification is not yet recorded; see [qualification](qualification.md) and [Open blockers](#open-blockers) |
| Controller and worker packages | x86_64 and arm64 Linux archives with a digest manifest, license inventory and manifest verifier | [releasing](releasing.md) |
| Deployment | systemd units, container and Podman Quadlet examples for the controller, the web interface and a worker, nginx and Caddy configurations, fully local operation without network. The web container example is checked by parsing only | [deployment](deployment.md#the-shipped-examples), [onboarding](onboarding.md) |
| Git sources | GitHub App ingress and checks, and a generic Git remote through a hook | [sources](sources.md), [generic Git verification](generic-git-verification.md) |
| Caches, secrets, tenants, OAuth CLI and MCP | Implemented; revalidation continues in the correctness pass | Per-area tests listed in [qualification](qualification.md#stages) |
| Linux microVMs (Firecracker) | **Not a v0.1 support claim.** The executor and its gated tests exist, the x86_64 worker package carries the pinned Firecracker, guest kernel and agent, and `worker --check` reports each missing piece. No run closes the microVM executor's end-to-end gate, and per-attempt snapshot restore and microVM network policy are not verified | Needs a KVM host; hosts without KVM keep rootless Podman |
| GitHub Actions runner mode | **Not a v0.1 support claim.** Intake, provisioning and a Linux runner sandbox on rootless Podman exist; the sandbox's egress gate, microVM and Windows runners and every runner-mode measurement are open ([runner mode](runner-mode.md#what-this-release-verifies-and-what-it-cannot)) | After v0.1 ([backlog](backlog.md)) |
| Windows | The CLI is packaged for Windows. **No Windows worker or Windows job execution exists**; a job that requires `runs_on.os: windows` is refused with an explanation by placement | Planned after v0.1 |
| Hostile fork pull requests | Not supported. A fork pull request is ignored. Rootless containers alone are not a sufficient boundary | Needs the microVM pool |
| Web interface | Optional separate process (`sentinel-web`); the controller, CLI and MCP work without it. Its container example has not been built or started on a verification host | [web interface](web-ui.md#known-limits), [deployment](deployment.md#what-was-verified) |

## Measured performance

What has been measured, under which conditions, and what has not is in [performance](performance.md). No figure is copied here.

## Claims this release does not make

- **No claim that a release gate is met.** The gates are at most 4 s of engine overhead at p95 per pilot lane (G1), at most 0.75× the time of a self-hosted GitHub runner on the same host (G2), no wrong verdict in 500 jobs on three workers under faults (G3), and a first green run within 30 minutes of a fresh install (G4); [performance](performance.md#release-gates) states where each stands. The thresholds and workloads are not changed to fit.
- **No claim against Blacksmith.** It is a published comparison, never a gate, and no Blacksmith execution has been measured; a self-hosted GitHub baseline is not Blacksmith evidence.
- No claim for runner mode, microVM or Windows performance; none has been measured as a supported path.
- The one-run Blacksmith startup probe in the plan is a comparison reference only.

## Open blockers

| Gate | State | What is missing |
|---|---|---|
| Release gates G1 to G4 | Open | A passing record of each on the final tree ([performance](performance.md#release-gates)) |
| B10 shadow parity and switch | Open | Committed anonymized parity evidence and the documented rollback |
| Q11, Q12, Q13 host management | Open | UI-generated enrollment, authoritative host caps and placement, and the real-fleet verification |
| Part 24 correctness pass | In progress | Remaining findings; closure also needs the items above |
| V05 release qualification | Harness drafted | A recorded PASS from [qualification](qualification.md) on the final commit and packages |
| M-series (microVMs) | Open | M01 to M06 and M08 are required before any verified Linux microVM claim; M07 (Windows guests) and M09 (hostile fork pool) are later |
| Runner mode (AR-series) and Windows workers (N-series) | Not part of v0.1 | Out of the v0.1 support set; runner mode's state is in the [backlog](backlog.md) |
| Onboarding end to end (V03) | Written, not walked | One pass through [onboarding](onboarding.md) on a fresh host |
| Owner prerequisites X1 to X7 | Open | Each is listed as an unverified limit in [support limits](support-limits.md#unverified-against-the-real-counterpart) |

v0.1 is tagged only when the required correctness and operational gates are met. A gate is never checked off through a documentation exception.

## Release checklist

**To fill at the tag.** Nothing below is done.

- [ ] Version, tag and commit: *to fill*.
- [ ] Package digests (`SHA256SUMS`, `release-manifest.json`): *to fill from the release build* ([releasing](releasing.md)).
- [ ] Release-qualification record on the final commit and packages: *to fill* ([qualification](qualification.md)).
- [ ] [Support limits](support-limits.md) re-read against the final tree; every row still true.
- [ ] Every release gate in [performance](performance.md#release-gates) passes on a committed record, or is published as unmet or blocked.
- [ ] This page's draft status line removed.

## Upgrading and compatibility

A new deployment starts at the current schema. An upgrade of an existing deployment follows [upgrades](upgrades.md); rollback to an older release is, from the current schema, only possible from the pre-migration copy or a backup. Versioned contracts and their change history are in [compatibility](compatibility.md).
