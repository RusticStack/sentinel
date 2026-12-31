# Ideas

Things people ask for that are not built, with what is known about each. Nothing here is planned. [Open work](../TODO.md) is.

## Pull requests from forks

The pipeline of a pull request is read from the merge that is tested, so whoever opens one writes what runs. Today such a pull request is ignored (`fork_pr`).

If they are to run: only for a repository that opts in, only in microVMs, without network, on a pool that takes nothing else, with limits on disk, time and number. Never with a secret, and a job that declares one fails instead of running without it. Their caches need a trust level of their own: the one of ordinary pull requests is read by runs that do receive secrets. Approving a single fork's commit to run with secrets was considered and dropped, because one overlooked line in the diff gives away every secret of the repository. Merging the change into a branch of the repository does the same with the usual rules.

It needs microVMs proven on real hosts first, and measured limits.

## Workers in the cloud, on demand

A machine can already join on its first boot. What an autoscaler lacks is a question it can ask and a right it can hold:

- **Demand by kind of machine.** Only "no worker could run this" and "the workers that could are full" may start a machine. A job that waits for a dependency or a lock looks the same in the metrics today, and a machine would not help it.
- **A token that can only enroll workers into one pool,** with a rate limit of its own.

The controller would not start machines itself. Scaling down has to drain and wait, because a running job cannot move, and a job may run for a day.

## Sign-in through a company's identity provider

It would be one more way to prove who somebody is, beside the password and GitHub, stored by provider and immutable subject. Who gets an account and which role stays Sentinel's decision. An email address in an assertion must not take over an existing account, no claim may grant platform administration, and the subject has to include the issuer, because two directories can use the same one. The local recovery command stays the way back in. OpenID Connect first; SAML only for somebody who needs it. No directory sync.

## A second controller

One controller is correct because one transaction sees all jobs, capacity and quotas. Two on one database file is not possible: SQLite needs both on one host. That leaves two designs:

- **A standby** that takes over when a leader's lease runs out. Every write would have to check that lease, the files have to be where the standby can read them, and the key that workers trust would be on two machines.
- **One controller per group of organizations.** Then the capacity of a shared worker is no longer counted in one place, and placing a job becomes a transaction across two databases.

Neither is worth it before a measurement shows one controller at its limit, or someone needs to be back faster than a restore takes.

## Jobs on Windows

Either natively on a Windows worker, or in a Windows guest on a Linux machine with KVM. Firecracker cannot start Windows, so guests need Cloud Hypervisor, and only a restored snapshot makes them start fast enough. Native jobs need an isolation of their own (a job object with an account per slot, an AppContainer or a Windows container), which nobody has measured. The pipeline language already accepts `runs_on.os: windows`; such a job waits, because no worker offers it.

## Ending a job that holds up the disk

Where a machine restarts when a process waits too long, a guard lifts the limit on writes for a minute, and after more than three times within an hour the worker names the control group that wrote most. It does not end that job: the numbers show who wrote most in that minute, not who meant harm, and a job that is ended for it needs a reason its owner can act on.
