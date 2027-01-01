# Recipes

How to set up caches for common toolchains, and servers for tests. The complete, working examples are in [`fixtures/recipes`](../fixtures/recipes); every one compiles as it stands.

Every job starts from the image, and what the one before wrote is gone. A cache needs two things: a path under `cache`, and the variable that makes the tool write there.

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
| rustup | `RUSTUP_HOME` | `downloads` | `rust-toolchain.toml` |
| pnpm 11 and newer | `pnpm_config_store_dir` | `downloads` | `pnpm-lock.yaml` |
| pnpm 10 and older | `npm_config_store_dir` | `downloads` | `pnpm-lock.yaml` |
| Bun | `BUN_INSTALL_CACHE_DIR` | `downloads` | `bun.lock` |
| pip | `PIP_CACHE_DIR` | `downloads` | `requirements.txt` |
| Maven | `MAVEN_OPTS=-Dmaven.repo.local=/cache/m2` | `downloads` | `pom.xml` |
| Gradle | `GRADLE_USER_HOME` | `downloads` | `gradle.lockfile` |

Cache a tool's whole home, not a directory in it: Cargo also writes beside `registry`. Put what need not be kept in `/tmp`.

What is built from the checkout does not belong in a `downloads` cache: another job would use it as if it had been downloaded, although it was built from another commit. `mvn install` puts the project's own modules there. Use `verify` or `package`, or remove the project's own group from the repository as the last step: `rm -rf /cache/m2/com/example/shop`.

Java does not look at `HOME`. Without the variables above, Gradle and Maven write to `/root`, whatever `HOME` says.

## Rust with clippy and rustfmt

The official `rust` images have neither, and what is added to their toolchain is gone after the job. Let rustup install one into a cache:

```yaml
image: rust:1
runs_on: {labels: [egress]}
env:
  RUSTUP_HOME: /cache/rustup
  CARGO_HOME: /cache/cargo
  CARGO_TARGET_DIR: /cache/target
cache:
  - {name: toolchain, class: downloads, key: "toolchain-${{ hash_files('rust-toolchain.toml') }}", paths: [/cache/rustup]}
  - {name: crates, class: downloads, key: "crates-${{ hash_files('Cargo.lock') }}", paths: [/cache/cargo]}
  - {name: target, class: compiler, key: "target-${{ hash_files('Cargo.lock') }}", paths: [/cache/target]}
steps:
  - id: toolchain
    run: |
      rustup set profile minimal
      rustup toolchain install --no-self-update
      rustup component add clippy rustfmt
  - {id: format, run: cargo fmt --all --check}
  - {id: clippy, run: cargo clippy --workspace --all-targets -- -D warnings}
  - {id: test, run: cargo test --workspace}
```

`rust-toolchain.toml` says which version. Without that file, name another one in the key and put `rustup default stable` before `rustup toolchain install`. The first run downloads the toolchain, later ones find it there. A job that only builds and tests needs none of this: without `RUSTUP_HOME` it has the image's own toolchain.

## pnpm in the version of the project

The `node` images have no pnpm. `npx --yes corepack@latest pnpm install --frozen-lockfile` takes the version that `packageManager` in `package.json` names, and the newest without one. Set `COREPACK_ENABLE_DOWNLOAD_PROMPT: "0"`.

## Java images

| Image | Has, besides Java |
|---|---|
| `eclipse-temurin` | Enough for `./gradlew` and `./mvnw`; no git, curl or unzip |
| `maven` | Maven, git, curl; no make |
| `gradle` | Gradle, git, curl, unzip, make |

`./gradlew` works in all three. Take the Java version that the wrapper supports: Gradle runs on Java 25 from 9.1.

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

## Servers beside a job

[`services`](pipeline-schema.md#services-services) start a server next to the job. The job reaches it by its name, and what makes it ready differs:

| Image | `env` | `ready` |
|---|---|---|
| `postgres:18` | `POSTGRES_PASSWORD`, `POSTGRES_DB` | `pg_isready -h localhost` |
| `mysql:9` | `MYSQL_ROOT_PASSWORD`, `MYSQL_DATABASE` | `mysqladmin ping -h 127.0.0.1 -pexample` |
| `mariadb:12` | `MARIADB_ROOT_PASSWORD`, `MARIADB_DATABASE` | `healthcheck.sh --connect --innodb_initialized` |
| `mongo:8` | | `mongosh --quiet --eval "db.runCommand({ping: 1})"` |
| `redis:8` | | `redis-cli ping` |
| `valkey/valkey:9` | | `valkey-cli ping` |
| `rabbitmq:4` | | `test -s /var/lib/rabbitmq/.erlang.cookie && rabbitmq-diagnostics -q check_port_connectivity` |
| `nats:2-alpine` | | `nc -z localhost 4222` |

Name the host in the test's configuration, not `localhost`: `postgres://postgres:example@postgres/app`. Some test suites accept only `localhost` as a test database; let those read the host from a variable. An image without a shell, such as `nats:2`, cannot answer `ready`; take the variant that has one.

## Compose and Testcontainers

Take [`docker: true`](pipeline-schema.md#docker-docker) instead when the repository has its own Compose file, or when the tests start their containers themselves:

```yaml
integration:
  image: golang:1
  docker: true
  runs_on: {labels: [egress]}
  steps:
    - id: test
      run: |
        trap 'docker compose logs --no-color --tail=100; docker compose down -v' EXIT
        docker compose up -d --build --wait
        go test ./...
```

`--wait` returns when every service is healthy, and fails when one is not. Ports that the file publishes are on `localhost`. Testcontainers needs no setting.

## Dependencies without a network

Jobs have no network unless they ask for a worker with the label `egress`. The examples work without one, because their dependencies are in the repository. In your own you can:

- add `runs_on: {labels: [egress]}`, and use the public registries or a mirror of your own;
- keep the dependencies in the repository, for example with `cargo vendor` or `go mod vendor`.

The caches are the same either way.

## Links in a cache

Symbolic links are kept as they are, so a `.venv`, `node_modules/.bin` and pnpm's layout come back whole. What a link leads to has to be there as well:

- **Python**: `.venv/bin/python` leads to the Python of the image. In a `dependencies` cache that is always the same image.
- **pnpm**: `node_modules` leads into `node_modules/.pnpm`. In a workspace, name the `node_modules` of every package in the cache's `paths`, or cache only the store.

[What does not come back](cache.md#what-happens-in-a-job) is in the description of caches.
