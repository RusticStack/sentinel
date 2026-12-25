# Rust in this workspace

`rust-toolchain.toml` pins the newest stable release, and it moves with every release; the edition is 2024. Write for that compiler: no fallbacks for older ones, and the standard library before a crate or a helper of our own. Several of these are newer than what you may have learned. All of them compile here:

| Instead of | Use |
|---|---|
| a private struct whose only job is its `Drop` | `std::mem::DropGuard::new(value, cleanup)`; `DropGuard::dismiss(guard)` returns the value and runs nothing |
| nested `if let`, or a match arm that opens with one | let chains, and `if let` guards on the arm |
| `#[cfg(x)]` and `#[cfg(not(x))]` twins | `cfg_select!` |
| compare-and-swap loops, `fetch_update` | `update` and `try_update` on atomics |
| `position` and two slices over bytes | `split_once` and `rsplit_once`, which slices have too; `strip_circumfix`, `trim_prefix`, `trim_suffix` |
| `chunks_exact(N)` with `try_into` | `as_chunks::<N>()` |
| `String::from_utf8_lossy(&bytes).into_owned()` on bytes you own | `String::from_utf8_lossy_owned(bytes)` |
| `to_string()` on a number in a hot path | `number.format_into(&mut NumBuffer::new())` |
| `libc` calls to set file times | `fs::set_times`, and `fs::set_times_nofollow` for anything a job could have replaced |
| `push` and then `last_mut().unwrap()` | `push_mut` |
| `map_or(Default::default(), f)`, `Infallible` | `map_or_default(f)`, `!` |
| `assert!(matches!(..))` | `assert_matches!`, which prints the value |

Not sure whether something is stable? Compile five lines with `on-host.sh` instead of falling back to the older way.

- A dependency's version stands once, in `[workspace.dependencies]`. A dependency nothing uses is an error.
- New crate versions wait a week before they are taken (`global-min-publish-age` in `.cargo/config.toml`).
- Every `unsafe` block has a `// SAFETY:` comment that says why it holds.
