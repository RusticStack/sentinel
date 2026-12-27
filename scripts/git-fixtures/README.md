# Git fixtures

Real forges in containers, to check generic Git repositories (HTTPS, SSH and the `post-receive` hook) without a provider's API. They need rootless Podman, or Docker with `SENTINEL_FIXTURE_RUNTIME=docker`, and `git`, `curl`, `openssl`, OpenSSH and `python3`. They never need root.

| Script | Forge | Port | Hook it installs | Credential |
|---|---|---|---|---|
| `gitea-https.sh` | Gitea | 3443 | `hooks/post-receive.d/sentinel` | read-only token |
| `gitea-ssh.sh` | Gitea | 3022 | `hooks/post-receive.d/sentinel` | deploy key and pinned host key |
| `forgejo-https.sh` | Forgejo | 3444 | `hooks/post-receive.d/sentinel` | read-only token |
| `gitlab-ssh.sh` | GitLab CE | 3023 | `custom_hooks/post-receive` | SSH key and pinned host key |
| `bare-sshd.sh` | a bare repository | 2222 | `hooks/post-receive` | SSH key and pinned host key |

```sh
scripts/git-fixtures/run.sh exercise               # all: push twice, check that the hook delivered both
scripts/git-fixtures/run.sh up gitea-https         # one, and leave it running
scripts/git-fixtures/run.sh down
scripts/git-fixtures/controller-run.sh SERVER_PACKAGE WORKER_PACKAGE EMPTY_DIR   # with a real controller and worker
```

`up` starts from an empty volume every time. GitLab's image takes 5.8 GiB. Each fixture leaves its state in `${SENTINEL_FIXTURE_ROOT:-$XDG_STATE_HOME/sentinel-git-fixtures}/NAME/`: `binding.json` is what `sentinel admin source bind` reads, `hook.env` is the hook's address and secret, and `seed/` is a checkout to push from. The secret in `hook.env` is a placeholder; for a real controller put in the one of `admin source hook-token`.

A container cannot reach the host's loopback, so the hooks post to `host.containers.internal`.
