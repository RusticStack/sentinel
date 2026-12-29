# Cache recipes

How to set up caches for common toolchains. The complete, working examples are in [`fixtures/recipes`](../fixtures/recipes); every one compiles as it stands.

A job's root file system is read-only and nothing is kept between jobs, so a cache needs two things: a path under `cache`, and the variable that makes the tool write there.

```yaml
env:
  CARGO_HOME: /cache/cargo
  CARGO_TARGET_DIR: /cache/target
cache:
  - {name: crates, class: downloads, key: "crates-${{ hash_files('Cargo.lock') }}", paths: [/cache/cargo]}
  - {name: target, class: compiler, key: "target-${{ hash_files('Cargo.lock') }}", paths: [/cache/target]}
```

## Pick a class

| Class | For | After the lock file changed |
|---|---|---|
| `downloads` | What the tool downloads and checks itself | Used, and added to |
| `dependencies` | Installed dependencies: `node_modules`, `vendor`, `.venv` | Not used; installed again |
| `compiler` | Compiled output the tool checks per input: `target`, Go's build cache | Used; the tool rebuilds what changed |

A `downloads` or `compiler` key is a fixed start and a hash at the end. Give builds that must not share output different starts, such as `cc-race-` and `cc-coverage-`. A new image digest starts with empty caches, so two toolchains never mix. File times are restored, so tools that compare times work ([cache](cache.md#what-happens-in-a-job)).

## Toolchains

| Tool | Variables | Class | Hash |
|---|---|---|---|
| Cargo | `CARGO_HOME` | `downloads` | `Cargo.lock` |
| | `CARGO_TARGET_DIR` | `compiler` | |
| Go | `GOMODCACHE` | `downloads` | `go.sum` |
| | `GOCACHE` | `compiler` | |
| npm | `npm_config_cache` | `downloads` | `package-lock.json` |
| pnpm | `npm_config_store_dir` | `downloads` | `pnpm-lock.yaml` |
| Bun | `BUN_INSTALL_CACHE_DIR` | `downloads` | `bun.lock` |
| pip | `PIP_CACHE_DIR` | `downloads` | `requirements.txt` |
| Maven | `MAVEN_OPTS=-Dmaven.repo.local=/cache/m2` | `downloads` | `pom.xml` |
| Gradle | `GRADLE_USER_HOME` | `downloads` | `gradle.lockfile` |

Cache a tool's whole home, not a directory in it: Cargo also writes beside `registry`. Put what need not be kept in `/tmp`.

## Docker layers

A job with [`docker: true`](pipeline-schema.md#docker-docker) starts without images. BuildKit can write its layers to a directory and read them from there:

```yaml
docker: true
cache:
  - {name: layers, class: compiler, key: "layers-${{ hash_files('Dockerfile') }}", paths: [/cache/layers]}
steps:
  - id: build
    run: |
      from=
      [ ! -f /cache/layers/now/index.json ] || from=--cache-from=type=local,src=/cache/layers/now
      docker build -t app $from --cache-to type=local,dest=/cache/layers/new,mode=max .
      rm -rf /cache/layers/now
      mv /cache/layers/new /cache/layers/now
```

BuildKit decides itself which layers still fit. Writing to a new directory drops those that no longer do; in the same one they would pile up. It pays when making a layer takes longer than copying it: an image that only copies files is faster without.

## Dependencies without a network

Jobs have no network unless they ask for a worker with the label `egress`. The examples work without one, because their dependencies are in the repository. In your own you can:

- add `runs_on: {labels: [egress]}`, and use the public registries or a mirror of your own;
- keep the dependencies in the repository, for example with `cargo vendor` or `go mod vendor`.

The caches are the same either way.

## Symlinks are not cached

Only files and directories are kept. Tools that install links have to make them again:

- **Python**: `.venv/bin/python` is a link. Use `test -x .venv/bin/python || python -m venv .venv` before installing.
- **npm, Bun**: run `npm ci --prefer-offline` or `bun install` also after a hit; it makes `node_modules/.bin` again.
- **pnpm**: cache the store, or set `node-linker=hoisted` to cache `node_modules`.
