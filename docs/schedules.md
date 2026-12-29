# Schedules

A schedule runs a repository's pipeline at fixed times, in UTC. It takes two parts: the pipeline agrees to be scheduled, and a schedule on the controller says when.

## Set one up

In `.sentinel.yml`:

```yaml
on: [push, schedule]
```

On the controller's machine:

```sh
sudo sentinel admin schedule set --repo rep_... --cron "0 6 * * 1-5"
sudo sentinel admin schedule show --repo rep_...         # or --all
sudo sentinel admin schedule disable --repo rep_...
```

| Option | Default | |
|---|---|---|
| `--cron` | required | Minute, hour, day of month, month, day of week |
| `--ref` | `refs/heads/main` | What to run. The repository has to allow this ref ([sources](sources.md)) |
| `--overlap` | `skip` | `skip` leaves the time out while the previous run still goes; `cancel` stops that run and starts the new one |

`set` replaces the repository's schedule and prints the first time it will run. A repository has one.

A field is `*`, a number, a range `1-5`, a step `*/15` or `8-18/2`, or a list of those. Sunday is 0 or 7. If both day fields are restricted, either one is enough, as in cron. An expression that never matches is refused.

There are no time zones. `0 8 * * *` is 09:00 in Lisbon in summer and 08:00 in winter; if that matters, change it with the clock.

## What such a run is like

It takes the newest commit of the ref at that moment, with the pipeline of that commit. If the file has several pipelines, each one with `schedule` in its `on` runs.

- Its jobs get their [secrets](secrets.md#which-runs-get-secrets), and can have a [GitHub token](pipeline-schema.md#github-token-permissions), also one that writes, on the refs where jobs may write.
- It reads no caches of protected branches ([cache](cache.md#who-shares-a-cache)).
- It reports no check to GitHub.

## How it counts

A repository shows the state of its default branch, and a scheduled run on that branch is part of it, beside the pushes. If it fails, the repository fails until

- a later scheduled run of the same pipeline passes, or this one does when it is run again,
- a later time starts the scheduled pipelines and this one is not among them, because the file no longer has `schedule` in its `on`. A pipeline that could not start then goes on counting as failed,
- or the schedule is disabled or set to another ref.

A canceled run, and a time that started nothing, change nothing. A push that passes does not either.

## When a time is missed

Every time runs at most once, also across a restart. After a downtime only the newest missed time runs; the ones before are recorded as missed and are not caught up. While an organization is suspended nothing runs, and nothing is caught up afterwards.

`schedule show` has the last result. A run that could not start gives a reason:

| Reason | |
|---|---|
| `no_trigger` | The pipeline does not have `schedule` in `on` |
| `no_pipeline`, `pipeline_invalid` | The commit has no pipeline, or one that does not compile |
| `ref_missing`, `ref_not_allowed` | The ref is gone, or the repository does not allow it |
| `artifact_class_unknown` | The pipeline names an artifact class that does not exist |
| `app_permission` | A job declares a permission the GitHub App does not have. The detail says how to [grant it](github-app.md#let-jobs-write) |
| `source_too_large` | Reading the commit takes more than the controller fetches ([deliveries](intake.md)) |
| `source_unreachable`, `github_unavailable`, `storage_full` | It was tried again every two minutes, eight times |
| `superseded` | The next time came before this one could start |
