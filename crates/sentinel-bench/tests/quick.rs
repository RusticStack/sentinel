use std::process::Command;

/// The benches drive the store and cache through their public calls, so a change there can break one unnoticed.
#[test]
fn every_bench_still_runs() {
    let dir = std::env::temp_dir();
    let names: &[&str] = if cfg!(target_os = "linux") {
        &["store", "logs", "cache", "fleet", "shares"]
    } else {
        &["store", "logs", "fleet", "shares"]
    };
    for name in names {
        let out = Command::new(env!("CARGO_BIN_EXE_sentinel-bench"))
            .args([name, "--quick", "--dir"])
            .arg(&dir)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{name}: {stderr}");
        let result: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert!(result.is_object(), "{name}: {result}");
    }
}
