# Windows jobs

How to give a Linux worker Windows jobs. Each job gets a virtual machine of its own, made from an image you build on that worker, and nothing of it is left afterwards. For what a pipeline says, see [`os: windows`](pipeline-schema.md#windows-os-windows).

Sentinel contains no Windows and fetches none by itself. You build the image from Microsoft's files, on your word that you accept Microsoft's terms, and which licence your use needs is between you and Microsoft.

## What the worker needs

- x86_64 with `/dev/kvm`, and [microVMs](workers.md) that work.
- 70 GiB of free disk while an image is built, and 64 GiB for a [change](#keep-it-current). A finished one takes about 20 GiB with the Build Tools and Rust, and 10 GiB of downloads stay beside it. Changes make it grow, up to 60 GiB.
- Memory for a job's machine: what the job asks for, 4 GiB at least, and [what its virtual machine takes beside that](workers.md#limits-and-priority). For a short time as much again makes a [snapshot](#start-times), if jobs leave it. An image is built only while they leave 9 GiB, and changed or activated while they leave 5½.
- `job_network = "egress"` for jobs that use the network, and for activation.
- If you refuse private addresses to the worker's account, with `IPAddressDeny` of its slice for example, the exception `10.211.0.0/30`. The worker reaches a Windows machine there, in a network that exists for this machine alone:

  ```sh
  sudo systemctl set-property user-$(id -u sentinel-worker).slice IPAddressAllow=10.211.0.0/30
  ```

## Build an image

Name the files and the image in `/etc/sentinel-worker/worker.toml`:

```toml
[microvm.windows]
cloud_hypervisor = "/opt/sentinel-worker/current/microvm/cloud-hypervisor"
firmware = "/opt/sentinel-worker/current/microvm/CLOUDHV.fd"
agent = "/opt/sentinel-worker/current/microvm/sentinel-agent.exe"
image = "server"
```

Then, as root:

```sh
sentinel-worker windows-image --accept-microsoft-terms --build-tools --rust 1.101.0
```

This takes about 45 minutes on a disk that writes 25 MB a second, and downloads about 10 GB. It fetches Microsoft's evaluation of Windows Server 2025, checks it against the digest in Sentinel, installs it in a virtual machine and adds:

| Part | From | Licence |
|---|---|---|
| Drivers for the virtual disk, network and random numbers | [virtio-win](https://github.com/virtio-win/virtio-win-pkg-scripts) 0.1.302, pinned by digest | see the files in the medium |
| A display of 1920x1080, so that programs with a window can be tested | [Virtual Display Driver](https://github.com/VirtualDrivers/Virtual-Display-Driver) 26.12.3, pinned by digest, signed by SignPath Foundation. Its certificate is trusted in the image for this driver alone | MIT |
| [PowerShell](https://github.com/PowerShell/PowerShell) 7.7.1, which runs the steps. Its telemetry and its question for updates are off | GitHub, pinned by digest | MIT |
| `--windows-updates`: the updates Windows is offered, as [below](#keep-it-current) | Microsoft | as Windows |
| `--build-tools`: Visual Studio Build Tools 2022 with the C++ workload | Microsoft, the newest. Its installer runs only with a valid signature of Microsoft Corporation, also the one that was kept | Microsoft's own terms |
| `--rust VERSION` | static.rust-lang.org, checked by its published sums | MIT or Apache-2.0 |
| `--script FILE`: a PowerShell script of yours, run as administrator at the end | you | |

The build has the network of a job: it reaches the internet, but neither this machine, nor the controller, nor a private network that `job_network` does not name.

Steps run as a user who is no administrator. That user may make symbolic links, and paths may be longer than 260 characters, both for programs that ask Windows for it as Git, Node.js and Python do. Links in the repository and in [caches](cache.md#what-happens-in-a-job) arrive as links.

Nothing of this is in Sentinel's packages. `--medium ISO` takes an installation medium of your own. What was downloaded is kept beside the images for the next build.

A build does not replace an image that is activated or about to be: [change that one](#keep-it-current), or build under another `--name`.

Restart the worker when the image is there. `sentinel-worker --check` says whether Windows jobs are taken, and if not, why.

## Evaluation or licence

An evaluation takes no jobs unless you add `trial = true`, which is for trying this out. It stops taking them a day before the evaluation ends. A Windows that says it is not activated takes none either: a job then waits, and does not fail.

<a id="activation"></a>
### Activate an image

With a product key of your own:

1. On **Platform > Windows**, enter the edition and the key. Sentinel stores it sealed and shows only its last group. On the command line it is `sentinel admin windows set-key`, which reads the key from standard input.
2. Press **Activate** beside the image, or run `sentinel admin windows activate --worker ID`.

The worker then works on a copy of the image. On a disk that writes 25 MB a second the copy alone takes a quarter of an hour. It changes the edition in a machine without a network, starts it again and removes the key where users could read it. After one more start it looks at the edition and checks that the key is still gone. What goes wrong up to here costs no activation and leaves the image as it was, so that an evaluation goes on taking jobs; the page shows the reason. Only then does a machine get a network.

That machine first looks at what the activation needs: that the services of Windows for it start, that Microsoft's servers for it answer over TLS (`activation.sls`, `activation-v2.sls`, `validation.sls`, `validation-v2.sls`, `licensing.mp`, `purchase.mp` and `displaycatalog.mp` under `microsoft.com`, and `login.live.com`), and that the clock is right by what they say. If something is missing, Microsoft is not asked, no activation is used, the image stays as it was and the page says what failed. Otherwise it asks. When the answer is an error that Microsoft describes as one of its own service, such as 0x87E10BC6, or when no answer comes, such as 0x80072EE2, it waits five minutes and asks again from the same machine, for half an hour at most. Any other refusal ends it at once.

The image is replaced only by a Windows that says it is activated; if Microsoft refuses, the image takes no jobs, and the page and the journal of the worker show Microsoft's code, the kind of the key, how often it was asked, which servers Windows looked for and what it logged about it. It takes none either while all this runs. After that Sentinel does not try again by itself. An image that was sent to Microsoft once is sent again only when you say that this may use another activation: on the page, or with `--another-activation` on the command line. After an error of Microsoft's service none was granted, but the next try can use one, so you are asked then too.

From the moment Microsoft is asked, the worker keeps the copy until Windows says how it went. If the worker is stopped, the machine does not shut down or a disk is full in between, the page says that a copy is kept. **Go on** then finishes the image from that copy, without a network and without another activation. It needs the key the activation began with: if you replaced it, enter that one again first. Nothing removes the copy but you, with `sudo sentinel-worker windows-image --discard-activation` on the worker's machine; it takes as much space as the image. An activation that still waits for its worker is withdrawn when the key is replaced or removed.

The key goes to that one worker, over the connection of the worker, for this one time. The worker does not write it to a disk itself, but the machine that changes the edition does. So, before any machine gets a network, the key is removed from the registry and from every log and set-up file it is found in, and a copy in which one is still found is not activated. The machine that asks Microsoft is given the key once more, and Windows keeps it in the registry, where an activation may need it, until Microsoft has answered. That machine runs nothing but Sentinel's script: no job and no program of a user. Then the key is removed again, and the next machine, without a network, checks that it is gone. The disks of these machines are overwritten before they are deleted, after a failure and after a worker that was killed too. From that of the machine that asked, which may hold the activation, only the key is overwritten, before it becomes part of the image. That cannot reach what an SSD, a file system that writes everything to new places, or the swap space of the host still holds. What Windows keeps in its own licence store stays in the image. A worker on [a machine where others have root](workers.md#a-machine-where-others-have-root) is given no key.

An activation belongs to the image. All its machines share it, and a new snapshot or a new Sentinel does not use another. **A new image needs a new activation**, and Windows does not say how many a key has left. To update an image you need no new one: [change it in place](#keep-it-current), which keeps the activation.

## Start times

The first job of a size boots Windows. Beside it the worker makes a snapshot, and later jobs of that size start from it. It is written slowly enough that the job beside it keeps its disk, about 2 GiB in a minute or two, and until it is there other jobs of that size boot too. It needs as much memory as such a job, and if jobs need that memory it is made later. An image that was replaced, a new worker version or a new kernel of the host needs a new snapshot. The agent in a machine is always the worker's own, whatever the image was built with. A machine from a snapshot takes its job only once Windows has renewed its random numbers; if it does not, the job boots Windows.

## Keep it current

The machine of a job has the updates and tools of its image, and the update service is off in it. To get newer ones, change the image, as root:

```sh
sentinel-worker windows-image --change --accept-microsoft-terms --windows-updates --build-tools --rust 1.102.0
```

An activated image stays activated. No key is needed, and no activation is asked for. Give at least one of these:

| Option | What it does in a change |
|---|---|
| `--windows-updates` | Installs what Windows is offered and starts it again, until nothing is offered, for at most five rounds. Drivers are left out, and so is what Microsoft calls optional: previews, and another version of Windows. A download that fails is tried three times. An update that does not install fails the change |
| `--build-tools` | Updates the Build Tools to the newest of Visual Studio 2022, or adds them |
| `--rust VERSION` | Makes this version the default. The former one stays beside it, as `cargo +1.101.0` |
| `--script FILE` | Runs your PowerShell script after the others, as `SYSTEM`. An exit code other than 0 fails the change |

`--accept-microsoft-terms` is needed with the first two. `--name` changes another image than the one the configuration names. PowerShell 7 and the drivers stay as they were built.

The worker copies the image and changes the copy, in machines with the network of a build. The copy gets no network before its licence is found to be what the image says, and at the end it is started once more without one. Only if it then has the same edition, the same kind of key and the same activation does it take the place of the image, in one step. Whatever goes wrong before that leaves the image as it was. What a power cut or a killed command leaves is removed when the command or the worker starts next.

Jobs go on from the old image meanwhile. The next job after the change starts from the new one, without a restart of the worker, and a new [snapshot](#start-times) is made. A change needs 5½ GiB of memory that jobs leave, and 64 GiB of free disk, because updates fill the copy. It waits for neither: it is refused if they are not there. Until it ends, the worker offers jobs that much less memory. If jobs that it accepted before need it all the same, the worker ends the change, and the image and its licence stay as they were: start it again when fewer jobs run. If the worker itself is restarted during a change, the change fails; start it again. A change and an [activation](#activation) exclude each other, and so does a copy that is kept from one.

At the end the command prints what Windows says about its licence, its build number and the versions of the tools before and after, and the updates it installed. Expect hours on a slow disk: with one that takes 25 MB/s, a copy of 37 GiB, two updates, the Build Tools and one more feature of Windows took two hours, half of which was the first round of updates.
