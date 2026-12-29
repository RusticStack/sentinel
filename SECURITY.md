# Security

## Report a problem

Please report it privately: on the repository's **Security** tab, choose **Report a vulnerability**. If that button is missing, open an issue that says only that you have a security report, with no details, and you will get a private channel.

Say which commit you looked at, what an attacker needs to have, and what they gain. There is no release yet, so fixes go to `main` only.

## Who trusts whom

| Who | Is trusted with |
|---|---|
| Whoever controls the controller's host | Everything: the database, the master key, all secrets |
| A platform administrator | Accounts, workers and settings of all organizations |
| An organization's administrator | Its members, repositories, secrets and workers |
| Whoever can push a branch to a repository | The secrets that repository's runs receive. A pull request from a branch of the same repository gets them too |
| A worker's machine | The source, secrets and caches of every job it runs |
| A job | Nothing but its own workspace, its declared secrets and the caches of its trust level |

What a job prints, uploads or names is treated as hostile everywhere else: in the interface, in the API and in what coding agents are given.

## What holds

- Jobs never run on the controller, and a job has no network unless the operator gives it to the worker.
- Organizations cannot see each other's runs, logs, artifacts, caches or secrets.
- Secrets are encrypted with a key that is a file outside the database. They reach only runs whose pipeline is the file of its commit, on a ref the repository's source allows. A pipeline that somebody sends along gets none, and a pull request from a fork never runs. A secret can be kept for jobs that an administrator approved.
- Workers and the controller know each other by pinned certificates. A worker you revoke is refused at once.

## What does not

- **A container is not a wall against an attacker.** It shares the kernel of the machine. Run code you do not trust in microVMs, or not at all. Pull requests from forks are not run.
- **A worker with `job_network = "egress"` lets its jobs send anything they see to the internet.** The worker itself, private networks and cloud metadata are closed to them, except [networks you name](docs/workers.md#private-networks). Machines of yours at public addresses are open to a job as they are to everybody.
- **Redaction is a net, not a guarantee.** Exact values and their common encodings are removed from logs. A job that transforms a secret can print it, and files it uploads are not searched.
- **Sharing a worker pool shares machines,** and a job can tell that a machine has other work, though not whose ([what it can tell](docs/architecture.md#what-a-job-can-tell-about-its-neighbours)). Give an organization its own pool when that matters.
- **An operator can read everything.** Sentinel separates organizations from each other, not from whoever runs it.
- **The installers do not check who built a download.** The checksums protect against damage. For a release, [`gh attestation verify`](docs/releasing.md#verifying-a-download) says whether it comes from this repository's workflow; do that before you install the controller.
- **`sentinel server` speaks plain HTTP.** It expects a reverse proxy with TLS in front ([deployment](docs/deployment.md)).
