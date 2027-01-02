# Workers

A worker is a machine that runs jobs. It dials out to its controller, so it needs no open port, no public address and no VPN: a machine at home behind carrier-grade NAT works like one in a data centre. The controller needs one TCP port that workers can reach.

Both ends prove who they are with a pinned certificate (TLS 1.3, no certificate authority). The controller's port is silent: whoever connects without already knowing the controller's certificate gets no byte back, so a scan sees an open port and nothing else. Only enrolled machines get past the TLS handshake.

## Prepare the controller

Two settings in `server.toml`, then restart the server:

```toml
public_url = "https://ci.example.com"   # machines enroll here, so it must be https
listen = "0.0.0.0:7443"                 # workers connect here
```

Open TCP 7443 on the controller's firewall. Workers dial the host of `public_url` on the port of `listen`; they look the name up at every attempt and try each of its addresses, so moving the controller is a DNS change. Do not put an HTTP proxy in front of this port: it would end the encryption at the proxy. Forwarding the TCP port is fine; then name the address workers dial:

```toml
[workers]
address = "link.example.com:443"
```

The server package carries the worker packages it hands out, in `/opt/sentinel/workers`, so the two always have the same version. `[workers] releases` names another directory with the archives and their `SHA256SUMS`, and `mirror` a URL that machines download them from instead.

### Only on a private network

To keep the port off the internet, let the controller listen on one address of a network the workers share, such as Tailscale, WireGuard or a LAN:

```toml
listen = "100.101.7.2:7443"
```

It listens nowhere else. The address may appear after the server started, for example when the VPN comes up late in a boot. Workers have to join that network first; the installer says so when they have not.

## Add a machine

It needs Linux on x86_64 or arm64 with systemd and cgroup v2, root for the installation, Git, an SSH client, and Podman 4.9 or newer with its `overlay` storage driver, `newuidmap` and a systemd user session with D-Bus for the worker's account. Without that session a worker takes no jobs, because they could not be held to their limits, and it starts to take them once the session is there. The installer checks all of it before it changes anything and prints the package command for what is missing. Keep Podman current through your distribution: jobs choose their images, and its 2026 releases (5.8.11 and 6.1.3 onwards) fix ways a hostile image could reach past its container.

1. On the Workers page choose **Add a worker**, a pool and a name. Limits (CPU, memory, disk) and a priority are optional.
   The network of jobs is a choice of its own: see [below](#network-of-jobs).
2. Paste the command on the machine. It downloads a script from your controller, checks it, and runs it with `sudo`.
3. The page shows the machine as soon as it is connected.

```text
download  sentinel worker 0.2.0, digest verified
checked   Ubuntu 24.04, x86_64, Podman 4.9.3, cgroup v2, KVM available
reach     ci.example.com:7443 answered with the expected identity (31 ms)
disk      200 GiB for jobs, images and caches, in /var/lib/sentinel-worker.img
enrolled  wrk_01J... in pool "default" as "build-1"
started   sentinel-worker.service
connected build-1 is ready for jobs (microVM and container isolation)
```

The secret in the command works once and expires after an hour, so it may stay in the shell history. It is sent to `public_url` over HTTPS and appears in no URL, process argument, file or log. If you would rather not paste it, save it to a file and run the script yourself: `sudo sh install.sh install --name build-1 < secret-file`. The command ends in `--with-packages`, which lets the installer install what is missing; it never replaces an installed package, such as Docker's. Without that option it names what is missing and changes nothing. If your controller's certificate comes from an authority of your own, the machine has to trust that authority first. If `curl` calls the certificate not yet valid or expired, the machine's clock is wrong: `sudo timedatectl set-ntp true` sets it.

A new cloud machine can join on its first boot: use the same command as its user data. Without the page, `sentinel admin worker enroll --pool NAME` on the controller prints a secret, and `https://ci.example.com/api/v1/worker/install.sh` is the script.

"Ready" means that the worker can run a job, not that a process started. The exit status says the same: 0 ready, 1 failed and undone, 2 refused with nothing changed, 4 installed but not ready.

| It says | What to do |
|---|---|
| did not answer from this machine | Open the port on the controller's firewall (and in the cloud provider's) |
| answered, but it is not this controller | Another program has the port, or a proxy ends the connection |
| only on a private network | Join this machine to that network, then run the command again |
| took the connection and then said nothing | A middlebox holds the traffic back; try another port |
| refused the enrollment secret | It was used, withdrawn, mistyped or is too old: make a new one |
| installed here already | `sudo sentinel-worker upgrade`, or uninstall first |
| cannot run jobs | The reason follows; it is also in `systemctl status sentinel-worker`, and the worker tries again by itself |

Until the machine is enrolled a failure costs nothing: the same command works again. After that, the message names the worker to remove on the page.

## Network of jobs

Jobs have no network unless you allow it, and a pipeline that needs one asks for the label `egress` and waits until a worker has it. Allow it for code you trust: such a job can send what it sees to the internet. It reaches neither the machine itself nor private networks ([jobs](jobs.md#network)).

The command from the page carries the choice as `--job-network egress`, which whoever runs it as root can read and change. Without it there is none. The controller cannot change it later; the machine's owner can, at any time:

```sh
sudo sentinel-worker job-network egress --with-packages   # or none
```

This restarts the worker, as an upgrade does, which [cuts off the jobs that run at that moment](#upgrade). If it then cannot run jobs, the old setting comes back. `egress` needs `ip`, `nft` and `pasta`; with `--with-packages` they are installed if they are missing. The same install command with another value also works on a machine that is a worker already.

### Private networks

Jobs with a network do not reach `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and `100.64.0.0/10` (Tailscale), where other machines and the databases in Docker's networks are. If they need one, such as a registry in your own network, name it in `/etc/sentinel-worker/worker.toml` and restart the worker:

```toml
job_private_networks = ["10.20.0.0/16", "192.168.7.20/32"]
```

At most 16, each inside one of the four ranges and written with its first address; anything else stops the worker at its start. **Every job on this worker** can then reach them, whoever's it is. The addresses of the worker itself, the controller's port for workers and cloud metadata stay closed in any case. A worker that had `egress` before private networks were closed needs the line too, if its jobs use one.

A job reaches no site on its own machine either, not even by its public name, because every address the machine holds is closed. A job that checks or triggers such a site belongs on a worker elsewhere, which also sees the site as the world does.

Two things Sentinel cannot see. Some providers put a public address in front of the machine (1:1 NAT), and the machine itself holds only a private one. Where the provider's network leads such a connection back, a job reaches at the public address what the provider's firewall lets in, as any other machine on the internet does, except the controller's port for workers if the worker connects to it there. And the closed addresses are read when a job's container or microVM starts: one that the machine gets later, from a VPN for example, is open to that job until it ends, unless it is in a private network.

## What is on the machine

| Path | Contents |
|---|---|
| `/opt/sentinel-worker` | releases (`current`, `previous`), the files for microVMs, the record of what the installer made |
| `/etc/sentinel-worker/worker.toml` | the [configuration](configuration.md) |
| `/var/lib/sentinel-worker` | the machine's private key, caches, images and workspaces |
| `/var/lib/sentinel-worker.img` | the [file system](#beside-other-services) that is mounted there |
| `/etc/systemd/system/sentinel-worker.service` | the service; change it with `systemctl edit`. `sentinel-worker-disk.service` mounts the file system |
| `sentinel-worker-update.path`, `sentinel-worker-update.service` | install the release of the controller when it says so, as root, if it is [signed](upgrades.md#what-is-installed); `/var/lib/sentinel-worker-update` has how that went |

It runs as the account `sentinel-worker`, which has no login, its own range of subordinate ids and, on a machine with `/dev/kvm`, that group. Firewalls, sysctls, Docker, sshd and other services are not touched.

The worker calls Podman with `--transient-store`: images are on the disk, and what Podman knows of containers is in the account's runtime directory, in memory. A start and a removal then wait for no disk, however much jobs write to it, and a reboot leaves no containers. The worker removes their layers when it starts. It never makes the disk write an image at once, because that would wait for the data of everybody on the machine. What was pulled or built in the last 20 minutes before a crash or a power cut can therefore be damaged: the worker removes it at its next start and the next job pulls it again.

To look at the containers and images of jobs, use `sudo sentinel-worker podman`, with what you would ask Podman after it:

```sh
sudo sentinel-worker podman ps
sudo sentinel-worker podman images
sudo sentinel-worker podman load <image.tar
```

An image that you load or pull this way is safely on the disk when the command returns. Images that jobs pulled in the 20 minutes before the machine stopped may be damaged: the worker removes them when it starts again, names them in its log (`unwritten_images_removed`), and pulls them when a job needs them. After such a stop, start the worker before you load an image, or it is removed with them.

It calls Podman as the worker's account and with that option. Do not call `podman` under that account in any other way, and use the account for nothing else: without the option even `podman ps` can take the files from a container that is just starting, whose job then fails.

Where SELinux is on (Fedora, RHEL), jobs in containers stay confined by it. The worker gives its own directories the type `container_file_t` when it starts, and those of a job and its caches the categories of its organization, which keep the containers of the others out. So do not run `restorecon` on `/var/lib/sentinel-worker`: jobs could then not read the caches that are there. If it has happened, stop the worker, delete `/var/lib/sentinel-worker/cache` and `/var/lib/sentinel-worker/tenants` and start it again. The second is there instead of the first on a machine [where others have root](#a-machine-where-others-have-root), with a directory for each organization.

`systemctl status sentinel-worker` shows where it stands: `connected to ...`, `retrying ...` with the reason, or `cannot run jobs: ...`. A worker that loses its controller keeps trying, in the end about every 30 seconds. One that was removed on the controller stops for good with status 3.

### What somebody with root on it can read

Whoever has root on a machine sees everything of a job for as long as it runs there: its checkout, its memory, its secrets and where it connects to. No setting changes that.

What stays there afterwards says little about whose it is. Caches, Git mirrors and private images have names that are different on every machine and mean nothing without a key that only the controller has. The address of a repository or of a private image is in no argument of a process, in no file that is kept and not in the journal. It stays in what the content says of itself: a dependency's own files, a commit's author, a public image's name.

A Git server that does not speak version 2 of Git's protocol gets one process whose arguments name it. The worker needs Git 2.31 or newer.

### A machine where others have root

Answer "Can other people get root on this machine?" with yes when you add it. The worker's page changes it later, and so does `sentinel admin worker others-have-root --id wrk_... yes` on the controller. The machine then finishes the jobs it has, wipes the caches, mirrors and private images it kept, and takes jobs again. Every member of an organization sees the answer on the workers page for the machines its jobs may use.

**Not on the controller's machine.** On a machine that also runs the controller this answer protects nothing. Root there reads the controller's master key, makes the keys of every organization from it and finds a readable copy of the caches in the controller's own storage.

On such a machine nothing of an organization stays readable once its last job there has ended:

- Caches, Git mirrors and workspaces of an organization are in a directory of its own, which the file system encrypts (fscrypt, AES-256-XTS). The controller sends the key with each job, one for each organization and machine. The worker keeps it in memory only, gives it to the kernel with the organization's first job and takes it back after the last. Without it no file opens and names are unreadable.
- Encryption does not notice a changed byte. Each time the directory is opened, a cache is read against its recorded digests before a job gets it, and one that differs counts as a miss. Git mirrors have only the checks Git makes itself.
- Private images are removed with the organization's last job, so the next one pulls them again.
- What Podman knows of containers is in memory only. Its database there is rebuilt after that job, so it no longer holds names, paths and images of containers that are gone.
- The machine is not told which images to fetch ahead.

This needs a file system that can encrypt. The [disk the installer makes](#beside-other-services) can. Without one the machine keeps no cache and no mirror for the next job, and the worker's journal says so (`storage_not_encrypted`). An ext4 file system that you made for the worker learns it while it is not mounted; `/var/lib/sentinel-worker.img` is the file or device it is in. Go on to the next command only when the one before it succeeded: `tune2fs` can damage a file system that is still mounted.

```sh
sudo systemctl stop sentinel-worker user@$(id -u sentinel-worker).service
sudo umount /var/lib/sentinel-worker
sudo tune2fs -O encrypt /var/lib/sentinel-worker.img
sudo mount /var/lib/sentinel-worker
sudo systemctl start sentinel-worker
```

Do not do this to the file system the machine starts from: some boot loaders cannot read it afterwards.

Not covered:

- Root sees everything of a job while it runs, and can change it.
- Sizes, times and the number of files and directories stay visible.
- An older encrypted copy of the same files that somebody puts back opens. A job then works with what an earlier one left.
- Where the kernel refuses an organization's key, its directory is not encrypted and is removed with its last job. The worker writes `storage_key_refused` to the journal.
- A file that a process still has open stays readable until it is closed. The worker tries again every half minute, and writes `storage_still_readable` to the journal when that did not help either.
- Private images and other things that could not be removed after the organization's last job stay readable until a later try removes them. The worker tries again every half minute, and writes `storage_not_removed` with the reason to the journal when that did not help either.
- A worker that is killed and never starts again leaves the keys of the organizations that had a job in the kernel, until the file system is unmounted. The next start takes them back.
- A job in a container can give the kernel keys of its own through the worker's account. It can use up what the account may have, which costs caches as above. It cannot see another organization's key or directory.
- Podman's database keeps for some minutes or until the next job the random id of a container that is gone, when it ended and its exit code. Of a GitHub runner it also keeps its random name and the runner image, until a job of a pipeline ends there.
- What is removed is not overwritten. Until the disk reuses the space, somebody who reads the raw disk can find parts of it. That is so for private images, for what a container writes outside its workspace and its caches, and for a microVM's disks. All of these lie outside the encrypted directory and are removed with the job, private images with the organization's last one. Put `/var/lib/sentinel-worker` on a disk you encrypt if the machine may be taken away; it does not help against root while it is mounted.
- Images that are pulled without credentials keep their public names.
- While the controller cannot be reached, logs that it has not confirmed wait on the machine.
- The machine knows the address of its controller and its own name.

## Limits and priority

The controller decides how much of a machine it uses. A machine reports its size; the limits you set cap it, and it is never offered more than the smaller of the two. Change them on the Workers page or with `PUT /api/v1/admin/workers/{id}/policy`.

A lower limit never stops running work: the machine gets nothing new until what it holds fits. By default the machine expected to finish first gets the job. With `placement_order` set to `priority` in the [settings](configuration.md#settings) a higher priority goes first. A machine that can do more than another of its pool, for example the only one with Windows, microVMs or a label, comes after that one whatever its speed: it gets a job that does not need this only when the other has no room for it, and then at once. A higher priority goes before that too. None of this gives a job to a machine that lacks its architecture, isolation, labels, pool or room. `GET /api/v1/admin/placement` shows the order and what decided it.

**Memory.** A job may hold as much as it declared, and ends if it needs more. Linux would also end jobs that only write files faster than the disk takes them, small ones first. So the worker lets the kernel write a job's files out at the limit instead, and a job of any size reaches at most 64 MiB more than it declared: while files are being written, or in the seconds before it ends. Those 64 MiB are not reserved. They come out of what the worker leaves to the machine, and a limit on all jobs together ([below](#beside-other-services)) counts them. If the whole machine runs out of memory nevertheless, the kernel ends jobs before other programs.

**Memory of a microVM.** The job has what it declared, and the virtual machine around it takes 512 MiB and 4 % of the job's memory more: 8.8 GiB for a job of 8 GiB. The worker's limit counts all of it, so a job as large as that limit no longer fits: let the limit be that much larger, or the job smaller. What a job writes to its disk first stays in the machine's memory. When it has filled the room above the guest, only this virtual machine waits for the disk. A job whose virtual machine was ended from outside all the same fails as a fault of the machine, which says whether memory ran out, and runs again by itself only with `repeatable: true`.

**Machines that are no job.** Beside jobs the worker starts machines of its own: to make a snapshot from which later microVMs start, to activate a Windows image, and to build or [change](windows-jobs.md#keep-it-current) one. They take only memory that no job may still need. What counts is what the accepted jobs may take at most, not what they use now. A snapshot waits for its memory up to ten minutes, and is ended and made later if a job comes that needs it. The memory of an activation, a build and a change is left out of what the worker offers until they have ended, and none of them starts while jobs leave too little. A worker may have accepted jobs before it knew of a build or a change. If they need its memory, the build or the change is ended and its command says so; the image in use stays as it is. An activation is never ended for a job.

### Which job goes first

The organization whose jobs hold the fewest cores has the next turn, and in it the repository that holds the fewest. Among equals it is the one that was served longest ago, so the turn goes round also where there are fewer free places than organizations. There the job that has waited longest starts, if it fits what is free. Two kinds of jobs are preferred to that, each for 3 minutes:

- While a pull request waits, other jobs leave a quarter of the machine's cores free.
- While a job of 8 cores or more waits, jobs that came later and are smaller leave the room it needs.

A job that has waited for 3 minutes no longer gives way to pull requests. If it does not fit, room is kept for it, whatever its size: on every machine that could run it, jobs that came later start only if they leave the cores, memory and disk it asks for. That goes for its own repository and for those whose turn comes after it. A long job may stand in the way, so room is kept only for half of the time, in spells that get longer: from 3 minutes to 4½, from 6 to 9, from 12 to 18. An organization with a [share](tenancy.md#give-each-a-share) keeps room only from its own jobs.

[GitHub runners](runner-mode.md) and jobs leave each other this room too, by when their job was queued: for what waits in their own organization, and in those that hold no more cores than theirs.

One repository holds at most [two thirds of a machine](tenancy.md#what-one-repository-may-hold). Nobody leaves room for a job that this keeps out.

## Beside other services

On a machine that also runs other things, jobs share processors, memory and disk with them. The [limits](#limits-and-priority) on the Workers page decide how many jobs the machine is offered. The limits here hold whatever a job does.

**Disk.** The installer gives the worker an ext4 file system of its own, in the file `/var/lib/sentinel-worker.img`, which nothing jobs do can outgrow. It takes half of the free space, at most 200 GiB, and all of it at once, so nothing else on the machine can take that space. At each start of the worker its loop device is told to ignore `fstrim`, which would give back what the worker does not use yet. If the file has lost some of its space all the same, the worker's journal says so (`disk_not_reserved`), and `sudo sentinel-worker upgrade` reserves it again if 2 GiB stay free beside it. Where the newest release runs already, that does not restart the worker. `--disk GIB` after `--with-packages` in the install command sets another size, and `--disk 0` makes none; then the worker leaves only 2 GiB of the machine's disk free. With less than 40 GiB free it makes none either, unless you name a size. To change it later, uninstall the worker and add it again. A file system that you mounted at `/var/lib/sentinel-worker` yourself, over `/etc/fstab`, is not the installer's. If it lies in a file, the same is done for that file, and `X-fstrim.notrim` among its options keeps the weekly `fstrim` away before the worker has started too. Before you uninstall, stop the worker, unmount it and take its line away.

If the file system cannot be mounted one day, the machine starts without it and the worker does not: `systemctl status sentinel-worker` says `Dependency failed`. Jobs never fall back to the machine's own disk.

**Writes.** While jobs write as fast as they can, a database on the same disk waits longer for each commit. A limit helps, but only on the loop device of the worker's file system. On the disk of the machine it does harm: the journal that all share waits for the data the limit holds back, and so does every commit. Here jobs write at most 50 MB/s, set at each mount because the number of the loop device can change:

```sh
sudo mkdir /etc/systemd/system/sentinel-worker-disk.service.d
sudo tee /etc/systemd/system/sentinel-worker-disk.service.d/limit.conf <<'END'
[Service]
ExecStartPost=/bin/sh -c 'd=$$(findmnt -nro SOURCE /var/lib/sentinel-worker) && systemctl set-property --runtime user-$$(id -u sentinel-worker).slice IOWriteBandwidthMax= "IOWriteBandwidthMax=$$d 50M"'
END
sudo systemctl daemon-reload
sudo systemctl stop sentinel-worker user@$(id -u sentinel-worker)
sudo systemctl restart sentinel-worker-disk
sudo systemctl start sentinel-worker
```

This ends running jobs. It works only if `losetup -l` shows 1 under `DIO` for `/var/lib/sentinel-worker.img`, which the installer switches on where the disk can do it: otherwise the machine's memory takes the data first and writes it out without a limit.

What jobs have written and the limit holds back waits in memory, and an `fsync` on the worker's disk can wait behind it. How much that may be the kernel decides: `vm.dirty_ratio` percent of what each job may use, so an `fsync` beside jobs that write as fast as they can takes seconds, and longer the more memory the jobs have and the lower the limit is.

Where `kernel.hung_task_panic` is set, the machine restarts when a process waits longer than `kernel.hung_task_timeout_secs`, as such an `fsync` can. On such a machine each start of the worker does two things more:

- It bounds how much may wait: 50 seconds of writing at the limit, at most half of what the machine lets wait for all its disks. Jobs then notice the limit while they write instead of afterwards. In containers this slows down whoever writes here and there in a mapped file, as linkers do, so run such jobs in microVMs there. It needs Linux 6.2.
- It starts `sentinel-worker-guard.service`, because the bound does not cover direct I/O (`O_DIRECT`) of jobs in containers. When a process has waited for a third of that time, at most 40 seconds, the guard lifts the limit for a minute, or up to three while that same wait goes on, in which the queue reaches the disk as fast as the disk can, and says so in its journal. More than three lifts within an hour are a fault, which it names with the job's control group that wrote most.

`sentinel worker --check` and the worker's journal (`writes_not_bounded`) say when either is missing. If you change the limit or one of these settings while the worker runs, run `sudo sentinel-worker bound-writes`. Set or change the limit with `systemctl set-property`, as above: a number written to `io.max` by hand does not last.

To find the number, start with 25 and double it. At each step let a job write for two minutes, because the disk of a rented machine takes a short burst much faster than what it takes for long, and look at the slowest of 100 commits beside it:

```sh
for i in $(seq 100); do dd if=/dev/zero of=/var/tmp/commit bs=8k count=1 conv=fdatasync 2>&1 | tail -n 1; sleep 1; done | awk -F', ' '{ print $3 }' | sort -g | tail -n 3
```

Keep the last limit at which none took more than 0.05 s. If something else of yours writes much to the same disk, count both together.

**Processors and memory.** Give the worker's account a part of the machine, here 12 processors and 48 GiB, and put the worker's service into it. Then everything is inside, jobs with their services and microVMs as well as what the worker does itself: pulling images, building guests, Git and caches.

```sh
slice=user-$(id -u sentinel-worker).slice
sudo systemctl set-property $slice CPUQuota=1200% MemoryMax=48G MemorySwapMax=0
sudo mkdir /etc/systemd/system/sentinel-worker.service.d
printf '[Service]\nSlice=%s\n' $slice | sudo tee /etc/systemd/system/sentinel-worker.service.d/beside.conf
sudo systemctl daemon-reload
sudo systemctl restart sentinel-worker
```

It lasts, over restarts and upgrades. From then on the worker offers the whole processors and the memory of its share by itself: 46 of the 48 GiB, as 2 stay for what runs beside the jobs. Its journal (`memory_limited`) and `sentinel worker --check` say how much that is and which limit it comes from. It reads the limit when it starts, so restart it after a change. Before you uninstall the worker, take it away:

```sh
sudo rm -rf /etc/systemd/system/sentinel-worker.service.d /etc/systemd/system/sentinel-worker-disk.service.d
sudo systemctl revert user-$(id -u sentinel-worker).slice
sudo systemctl daemon-reload
```

## A worker that loses jobs

When a job is lost on a worker and then starts on another one, the fault was the worker's. After three such jobs in a row, with none of its own that started in between, it is held off: it gets no job for a minute, then one at a time. As soon as the steps of one start, it works as before. Each further loss holds it off longer, up to ten minutes. The worker list says so (`held_off_until_ms`), and so do the jobs that wait for it and the metric `sentinel_workers{state="held_off"}`. Look at the worker's journal for the cause. `workers undrain` gives it jobs again at once.

On a shared pool the losses have to be of different organizations, so that none can have a worker held off alone. Only platform administrators see that a worker of such a pool is held off; to anybody else its jobs wait for a free worker, because the losses may be [another organization's](tenancy.md).

## Upgrade

After an [update](upgrades.md#the-workers-follow) of the controller the workers follow by themselves. By hand, which a build of your own needs, upgrade the controller first. The page marks workers of another release; on each one run:

```sh
sudo sentinel-worker upgrade
```

**Drain it first**, with *Drain* on the Workers page or `sentinel workers drain WORKER`, and wait until it has no job. New jobs wait or go to other workers. After the upgrade, choose *Take jobs again* or run `sentinel workers undrain WORKER`. An upgrade restarts the worker. A job that has begun no step goes back to the queue and can start on another worker at once. The jobs whose steps run are cut off: those with [`repeatable: true`](pipeline-schema.md#running-again-after-a-fault-repeatable) run again, the others end as `infra_failed`.

If jobs have the network and the machine lacks a program for it, the upgrade names the package and changes nothing. It downloads the controller's release over HTTPS, which also works when the two no longer understand each other on the link. A release that cannot run jobs is taken back by itself. `sudo sentinel-worker rollback` returns to the previous one.

## Remove

Choose **Remove** on the page: the worker takes no new jobs, finishes what it has, and is then refused for good. `sentinel admin worker revoke --id wrk_...` cuts it off at once and gives up its running jobs. Then, on the machine:

```sh
sudo sentinel-worker uninstall
```

This removes the service, the account with its subordinate ids, and all files; `--keep-data` keeps the data, which is the `.img` file where the installer made one. Packages the installer added stay and are listed.

## Run a worker in a container

There is no service to install, so enroll once and keep the data directory. The secret comes on standard input:

```sh
sentinel worker enroll --controller-url https://ci.example.com --name build-1 \
  --config /var/lib/sentinel-worker/worker.toml --data-dir /var/lib/sentinel-worker < secret-file
sentinel worker --config /var/lib/sentinel-worker/worker.toml
```

[`examples/compose.worker.yaml`](../examples/compose.worker.yaml) does this with Podman.

## Replace the controller's certificate

Workers trust exactly the certificates they are told to, so the new one has to reach them first:

1. Make the new `controller.crt` and `controller.key` aside, and add the new fingerprint to every `worker.toml` as `controller_fingerprint_also`. Restart the workers.
2. Put the new files in the controller's data directory and restart it. Workers find it within a few attempts.
3. Make the new fingerprint `controller_fingerprint` and remove the old one.

The fingerprint is in the server's log line `link_listening`. Losing the old key before step 1 means enrolling every worker again; it is part of the [backup](operate.md#back-up).

## Bounds

At most 1,024 sessions, fewer when the open-files limit is lower (the server logs `session_cap_lowered`). 256 connections may be in their handshake, each for at most 10 seconds; an unknown address holds at most 8 of them, and a quarter is kept for addresses that workers came from in the last day. A connection that says nothing for 15 seconds is dead: the worker dials again, at least every 5 seconds while it has jobs, and they survive as long as their lease of 30 seconds does. An artifact that was on its way is sent again. Refused enrollments write at most 20 audit rows an hour. The counters are in [monitoring](operate.md#metrics); the messages are documented in the crate `sentinel-protocol`, and how each part works in the crate `sentinel-link`.
