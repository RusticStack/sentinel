//! An App whose key exists for this test process alone: the fake never verifies its signature.

use sentinel_github::{app::App, fake::FakeGithub};

pub const INSTALLATION: u64 = 41;
pub const REMOTE: &str = "https://github.com/account/widget.git";

pub fn app(github: &FakeGithub) -> App {
    static KEY: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let key = KEY.get_or_init(|| {
        let out = std::process::Command::new("openssl")
            .args(["genpkey", "-algorithm", "RSA"])
            .args(["-pkeyopt", "rsa_keygen_bits:2048"])
            .output()
            .expect("the openssl CLI must be installed to generate the test-only App key");
        assert!(out.status.success(), "openssl genpkey failed");
        String::from_utf8(out.stdout).expect("PEM is ASCII")
    });
    App::new(1, key)
        .unwrap()
        .with_endpoint(&github.base())
        .unwrap()
}

/// Installs the App on `account` with these permissions beside the ones every installation has.
pub fn install(github: &FakeGithub, account: u64, granted: &[(&str, &str)]) {
    let mut permissions = serde_json::json!({
        "checks": "write", "contents": "read", "metadata": "read", "pull_requests": "read",
    });
    for (name, access) in granted {
        permissions[*name] = (*access).into();
    }
    github.add_installation(
        INSTALLATION,
        &serde_json::json!({
            "id": INSTALLATION,
            "app_id": 1,
            "account": {"id": account, "login": "account", "type": "Organization"},
            "suspended_at": null,
            "permissions": permissions,
        })
        .to_string(),
    );
}

pub fn now_ms() -> i64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    i64::try_from(now.as_millis()).unwrap()
}
