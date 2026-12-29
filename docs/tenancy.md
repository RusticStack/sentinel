# Several organizations on one deployment

For whoever runs Sentinel for organizations, or people, that must not know of each other, and has to decide what they may share.

Nobody but a platform administrator is told that another organization exists. It is in no list, no count, no error and no event, and a name that belongs to it answers like one that belongs to nobody. A person who is a member of two organizations sees both; each of them sees only what that person does in it.

What remains is what one can work out from a machine or a service that both use. This page names it, and says what ends it.

## Choose what is shared

| | What one organization can notice of another | What it costs |
|---|---|---|
| A [dedicated pool](accounts.md#which-workers-an-organization-uses) for each | Nothing on the workers | A machine for each |
| A shared pool with a [share](#give-each-a-share) for each | How fast its jobs run on a machine others work on | What nobody uses of a share stays idle |
| A shared pool | Also that a job waits although the machines look free | A third of a machine stays idle while only one organization has work there. [100 switches that off](#what-one-repository-may-hold) |

A deployment for each organization is the only arrangement in which nothing at all is shared.

## Give each a share

A shared pool can be opened with a share: so many cores, so much memory and disk of **every** machine in it are this organization's alone.

```sh
curl -X PUT https://ci.example.com/api/v1/admin/pools/pol_.../grants/acme \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"cpu_millis": 8000, "memory_bytes": 17179869184, "disk_bytes": 107374182400}'
```

The organization then sees machines of exactly that size. Its jobs are placed within the share, a job that is larger is told that no worker is large enough, and "busy" can only mean its own jobs.

- In one pool every organization has a share or none has. **Platform → Pools → Change → Divide into shares** gives all of them one at once.
- Together the shares may not be larger than the smallest machine of the pool. A machine that is added later and is smaller, or a limit lowered later, is not refused, but then the shares overlap there. So they do on a machine that has workers in two pools.
- What one does not use stays idle; no other organization borrows it. Two that share a machine half and half and are never busy at the same time each have half the speed they could have.
- In a burst of 10,000 jobs on 100 workers, 70 % of them from one of four organizations with a quarter each, the last job started after 18 rounds of the fleet instead of 7. Finding a job for a worker took the controller 0.08 ms in the middle and 0.8 ms at the 95th percentile, instead of 0.12 and 0.2 ms.
- A share limits what is reserved, not how fast the machine is.

## What one repository may hold

The jobs and [GitHub runners](runner-mode.md) of one repository together hold at most 67 % of a machine's cores and memory, so that whoever comes next finds a place. On a machine with 12 cores and 40 GiB that is 8 cores and 26.8 GiB. In a shared pool without shares the same holds for each organization together; within a share, the percentage is of the share.

It holds **also while nobody else waits**: a job that runs is not stopped for one that comes a minute later. The price is that a third of the machine stays idle, and a large run takes longer, whenever only one repository has work. If you would rather have that third, set 100, which is no bound:

- For a pool: **Platform → Pools → One repository, at most**, or `sudo sentinel admin pool bound --name default --percent 100`.
- For one repository, instead of what the pools say: its **Settings → Workers**, or `sudo sentinel admin source bound --repo rep_... --percent 50`. Its organization's administrators may do that. It takes nothing from other organizations, because the pool's bound for each of them stays.

Three things are not held back:

- A single job larger than the bound runs once its repository holds nothing else on that machine. Its repository's later jobs let it go first when it has waited for 3 minutes.
- Where a pool, or a share, belongs to one organization and none of its other repositories had a run in the last 7 days, the repository has all of it.
- Disk has no bound.

What a job waits for says so: "this repository already uses 8 of its 8 cores on a worker" to a platform administrator, and to a member that it uses as much of the workers as it may.

## What one organization can notice of another

**On a shared pool without shares**

- A job waits although the organization's own jobs leave room. The reason it is given is "waiting for a free worker", which is the same for everything others can cause, a machine that is [held off](workers.md#a-worker-that-loses-jobs) included.
- Free disk moves without its doing, so a job that asks for much disk can be told that no worker has as much.

**On any machine that others use, with shares too**

- Jobs run slower or faster than usual: processor caches, the disk and the network are not divided.
- An image it never used is there already, and its job starts sooner.
- A job with `docker: true` can recognize a machine it was on, and read since when others may have used the same image there, from the ID of its Docker engine and the dates of the engine's files.
- In a container, a job can read how busy the machine is and how full its disk; in a microVM it cannot. [The whole list](architecture.md#what-a-job-can-tell-about-its-neighbours).

**In what the controller does for all**

- Other people may have root on a machine of the pool. Its members see [which ones](workers.md#a-machine-where-others-have-root) on the workers page.
- Names are used once in a deployment. Only platform administrators create organizations, pools and workers, so nobody else is told that one is taken. The organization reads the names of its own pools and machines: do not call them after a customer, nor "shared".
- When the controller's disk is short, placement stops and uploads are refused for everybody.
- When too many requests, streams or messages wait at once, the controller answers "busy" or offers a link instead of a mail.
- Failed sign-ins and registrations are limited for each address on the network, so people behind the same one use up one allowance. Sign-ins that succeed do not count, up to 20 at once and then one every 3 seconds.
- A mailbox gets a few messages an hour, whoever sends them. A message that is too many arrives later; the sender is not told.
- An organization with a GitHub App of its own has a [sign-in address](accounts.md#sign-in) of its own. Whoever has it sees that there is an organization behind it, and on GitHub's page its App; it cannot be guessed, and an administrator can renew it.
- A GitHub account that cannot be connected may be another organization's. The answer does not say so.

**About a person who is in both**

- The display name, whether the account is active, and whether it has a second factor belong to the account, not to the membership.
- The account's identifier is the same in both. Somebody who knows it from one can use it to add the person to the other.
