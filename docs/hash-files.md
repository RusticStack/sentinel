# hash_files

`hash_files('pattern', ...)` in a cache key or a step's `if` gives one hash over the content of the files that match, as 64 hexadecimal digits. It reads the checked-out source before the job can change it. The rest of the expression language is in the [pipeline reference](pipeline-schema.md#expressions).

```yaml
cache:
  - name: cargo-registry
    key: "cargo-${{ hash_files('Cargo.lock', 'crates/**/Cargo.toml') }}"
    paths: [/usr/local/cargo/registry]
```

- A pattern is a path from the root of the repository, with `/` between its parts. `*` stands for any characters inside one part, `**` for any number of directories, and `**` at the end for every file below.
- The order of the patterns does not matter, and a file that two of them match counts once. The hash changes when a file's content, name or place changes.
- **No match is an error,** not an empty hash, so a wrong path cannot give every run the same key.
- A symbolic link, a special file or a mount that a pattern meets is an error. So is a file name that is not UTF-8 or contains a backslash.

| Limit | |
|---|---|
| Patterns in one call | 8, each at most 1,024 bytes |
| Files | 10,000 |
| Content of all files together | 256 MiB |
| Directory depth | 64 |
| Directory entries looked at | 100,000, so avoid `**` at the root of a large repository |

Beyond a limit there is no partial hash. A cache whose key it was is not used. In a step's `if`, that and every other error fails the job with the reason, and later steps run only if their condition asks for it. `sentinel pipeline explain` shows such a key as unresolved, because only a worker has the files.
