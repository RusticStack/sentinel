# Performance

What Sentinel measures about itself, how to run it, and the current numbers. A number appears here only with the record it came from; everything else is under [Not measured](#not-measured).

A record is one line of JSON in [`bench/records/`](../bench/records). It names the commit the measured binary was built from, the binary's SHA-256, the host by an anonymised label and its processor, the parameters and every sample or percentile. A harness refuses to start when it cannot say them, and a test refuses a committed record made from an uncommitted change. Percentiles are nearest rank, so each is a value that was measured. Records of different hosts are never combined.

## Release gates

v0.1 is released when all four pass on hardware the project owns. The thresholds live in [`bench/pilots.json`](../bench/pilots.json) and do not move to fit a result.

| Gate | Passes when | State |
|---|---|---|
| G1 engine overhead | wall time less the job's own steps is at most 4 s at p95 on every pilot lane, 20 samples each | not measured on this tree |
| G2 against a GitHub runner | every pilot lane takes at most 0.75x the time of a self-hosted GitHub Actions runner on the same host at the same commit, fresh tests forced on both sides | not measured on this tree |
| G3 right verdicts | 500 jobs on three workers, while workers and the controller are killed and links are cut, end with no wrong verdict | not measured on this tree |
| G4 first run | a fresh install reaches its first green run in 30 minutes by [the guide](onboarding.md) | not measured |

Blacksmith is a comparison to publish when access exists, never a gate.
