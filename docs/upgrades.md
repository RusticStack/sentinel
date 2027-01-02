# Upgrades

For whoever runs a controller. The data directory in the examples is `/var/lib/sentinel`.

An installed deployment [updates itself](#updates-from-github) to signed releases. A build of your own is upgraded with `sentinel server upgrade`. Either way `sentinel server rollback` takes it back ([deployment](deployment.md#upgrade)), and both follow [the steps below](#how-an-upgrade-works), which are also the ones for a deployment made by hand.

## Updates from GitHub

*Platform > Updates* shows what is installed, the newest release with its day and its notes, and what became of the last update. There is a choice of three:

| Mode | |
|---|---|
| Say so | The controller looks for a release every six hours, and the overview tells administrators of the platform. Somebody presses *Update now* and confirms it. This is the default |
| Install it by itself | In the hours you choose, by the clock of the controller's machine, and only a release that is at least a day old |
| Do not look | GitHub is not asked anything |

What is asked of GitHub is what its page of releases tells everybody. The request has no token and names neither the installation nor anybody in it.

On the controller's machine:

```sh
sudo sentinel server update --check              # the newest release, and whether it would be installed
sudo sentinel server update                      # installs it
sudo sentinel server update --version 0.5.0-rc.1 # a certain one, such as a candidate
sudo sentinel admin updates mode auto --hours 2-5
```

### What is installed

Only a release whose [manifest is signed](releasing.md#the-signature) with a key that the installed program knows, and whose package has the size and the digest that the manifest states. It has to be newer than what runs; going back is `rollback`. A candidate (a version with a dash) is found only where one runs already, or by its name. Look at the day of the newest release now and then: when it stays old while the project goes on, something keeps the newer ones from this installation.

The controller itself has no rights to install anything. It leaves a file with a version in its data directory, `sentinel-update.path` sees it, and `sentinel-update.service` does the rest as root: it asks GitHub itself, checks the release and runs the new release's own `server upgrade`. An update that somebody asked for while a backup is made waits for its end, and no backup of the schedule begins during an update. A request that meets another installation at work is turned away, and the page says so.

A release that does not come up is taken back, and the page says why. It is not installed by itself again, and neither is one that you went back from; *Update now* still does it. When the new controller has served and only the web interface does not start, going back could lose what was accepted meanwhile. If the release before can go on with the database as it is, it does; otherwise the new one stays, and the page says what is missing.

When the machine goes off in the middle, `/opt/sentinel/switch.json` still says from which release to which. At the next start the same service looks once whether the new one runs, and otherwise goes back. Workers do it alike with `/opt/sentinel-worker/switch.json`.

### In containers

An installation that the installer did not make is not updated from the page, which says so. [Build the images](deployment.md#container-examples) from the package of the new release, with its version as their tag, and start them in place of the old ones. The data stays in its volume, and the first start upgrades the database.

### The workers follow

Five minutes after the controller runs a new release, it takes the workers that are behind, one after another. In the mode *Do not look* it does so only after *Update workers*. It gives the worker no new jobs, waits until those it has are done, and tells it to update itself. The worker's machine fetches the package from the controller, checks the signature with the keys that *it* knows, and installs it. Once the worker is back with the new version and can run jobs, it takes them again, unless somebody had drained it, and the next one begins. Until then it cannot be given jobs by hand, and no activation of Windows begins on it.

The workers take what their controller runs, a candidate too: whoever gave it to the controller chose it by name. The controller names only a version. The worker makes the address of the package itself, from the address of its controller and the digest in the signed manifest.

`sudo sentinel-worker rollback` holds until somebody presses *Update workers* or a newer release comes.

| The page says | Meaning |
|---|---|
| Finishes its jobs first | After two hours with jobs, or away, the worker takes new ones again and is tried later |
| The update failed | It said why, or was not back within 45 minutes. The series ends there. Put it right and press *Update workers* |
| Is upgraded by hand | Its version cannot update itself, or the controller runs a build that was not signed: `sudo sentinel-worker upgrade` on that machine |

Windows images, and with them their [activation](windows-jobs.md#activate-an-image), are not touched by an update.

### Once by hand

The units that install updates come with the package. An installation of before gets them with its next `server upgrade`, and a worker with its next `sentinel-worker upgrade`; until then the page has the command. The workers of a controller that was upgraded by hand follow from the next update on: the signed manifest comes with the download.

### When it does not work

```sh
cat /var/lib/sentinel-update/status.json       # the last update, also after the controller was taken back
journalctl -u sentinel-update -n 100
journalctl -u sentinel-worker-update -n 100    # on a worker's machine
```

A fork, or a test, takes its releases from elsewhere with [`/etc/sentinel/update.toml`](configuration.md#where-updates-come-from).

## How an upgrade works

1. Take a [backup](operate.md#back-up), and keep `master.key` somewhere the backup is not.
2. Ask the **new** binary what it would do. It writes nothing, and the old controller may keep running:

   ```sh
   sentinel admin upgrade check --data-dir /var/lib/sentinel
   ```

   It reports the schema of the database and of the binary, SQLite's own integrity check, the free space needed (twice the database), whether `master.key` is there for the sealed values, where the copy will be kept, and which enrolled workers the new release would refuse. It exits 2 when something is in the way.
3. Stop the controller, replace the binary, and the web interface with it, and start the controller. The first command of the new release that opens the database upgrades it, a host-local `sentinel admin` command included.
4. Upgrade the workers at your own pace. A worker and a controller that share no protocol version part at the hello, and the worker's log says which side has to move. `GET /api/v1/workers` shows the version and software of each.

A database is refused, and left as it was, when a newer release has already upgraded it, or when no release of Sentinel made it. The same goes for a database of a development build whose schema has the same number and another content: go on with that build.

## What is copied

Before it changes a database, the controller copies it beside the original: `metadata.sqlite.v001` is the database as it was at schema 1. The copy takes its name only once it is durable, and the newest two are kept. The log line `schema_upgraded` names it. Objects, logs and keys are not copied, because an upgrade does not change them.

The whole upgrade of the database is one transaction. When any part of it fails, the controller does not start and the database is still at its old schema, so the older release starts again without the copy.

## Going back

An older release never runs on a database a newer one has upgraded. To go back:

1. Stop the controller.
2. Replace `metadata.sqlite` with the copy, and delete `metadata.sqlite-wal` and `metadata.sqlite-shm`.
3. Start the older release.

What was written after the upgrade is lost from the database. The files it left are collected by the storage pass, and the workers report what they still hold when they reconnect. If the copy is gone, [restore](operate.md#restore) the last backup from before the upgrade with the older release.
