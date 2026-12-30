//! The micro benches of the paths every job takes: the controller's database, log acknowledgement, the worker's caches
//! and placement. Each prints one JSON object; `bench/micro.py` stamps it into a record.
//!
//!     sentinel-bench store|logs|cache|fleet|shares|overdue --dir DIR [--quick]
//!
//! `history` and `workers` are the two halves of `bench/scale.py`, beside a real controller.
//!
//! DIR picks the file system under test; everything written there is removed. `--quick` runs tiny sizes to show that a
//! bench still works, and measures nothing.

use std::{fs, path::PathBuf, process::ExitCode};

#[cfg(target_os = "linux")]
mod cache;
mod fleet;
mod logs;
mod scale;
mod store;

fn err<E: std::fmt::Debug>(what: &'static str) -> impl FnOnce(E) -> String {
    move |e| format!("{what}: {e:?}")
}

/// Nearest-rank percentiles: always a value that was measured.
fn spread(mut ns: Vec<u64>) -> serde_json::Value {
    ns.sort_unstable();
    let rank = |p: f64| ns[((p * ns.len() as f64).ceil() as usize).clamp(1, ns.len()) - 1];
    serde_json::json!({ "n": ns.len(), "p50": rank(0.5), "p95": rank(0.95), "max": rank(1.0) })
}

fn run() -> Result<serde_json::Value, String> {
    let usage = "usage: sentinel-bench store|logs|cache|fleet|shares|overdue --dir DIR [--quick]";
    let (mut name, mut dir, mut quick) = (None, None, false);
    let mut args = std::env::args().skip(1).peekable();
    if let Some(name) = args.next_if(|name| name == "history" || name == "workers") {
        return scale::run(&name, args);
    }
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--dir" => dir = args.next().map(PathBuf::from),
            "--quick" => quick = true,
            _ if name.is_none() => name = Some(arg),
            _ => return Err(usage.into()),
        }
    }
    let (Some(name), Some(dir)) = (name, dir) else {
        return Err(usage.into());
    };
    let bench = match name.as_str() {
        "store" => store::run,
        "logs" => logs::run,
        "fleet" => fleet::run,
        "shares" => fleet::run_shared,
        "overdue" => fleet::run_overdue,
        #[cfg(target_os = "linux")]
        "cache" => cache::run,
        _ => return Err(usage.into()),
    };
    let scratch = dir.join(format!("sentinel-bench-{}", std::process::id()));
    fs::create_dir_all(&scratch).map_err(err("--dir"))?;
    let result = bench(&scratch, quick);
    fs::remove_dir_all(&scratch).map_err(err("clean up"))?;
    result
}

fn main() -> ExitCode {
    match run() {
        Ok(result) => {
            println!("{result}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("sentinel-bench: {e}");
            ExitCode::FAILURE
        }
    }
}
