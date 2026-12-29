//! The reverse proxy in front of the controller and the web interface. The installer writes what one needs, and sets Caddy
//! up when it is asked to.

use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

use super::Site;
use crate::host::{
    Failure, Host, Layout, Result, State, at, directory, go_on, must, packages, release, replace,
    staged,
};

const CADDYFILE: &str = include_str!("../../../../examples/Caddyfile");
const NGINX: &str = include_str!("../../../../examples/sentinel.nginx.conf");
const TRAEFIK: &str = include_str!("../../../../examples/sentinel.traefik.yaml");
/// How a proxy in a Docker network of its own reaches loopback.
const BRIDGE: [(&str, &str); 2] = [
    (
        "sentinel-bridge@.socket",
        include_str!("../../../../examples/sentinel-bridge@.socket"),
    ),
    (
        "sentinel-bridge@.service",
        include_str!("../../../../examples/sentinel-bridge@.service"),
    ),
];
/// Where the bridge listens.
const GATEWAY: &str = "172.30.71.1";
const EXAMPLE: &str = "ci.example.com";
/// Seconds Caddy may take until it listens.
const CADDY_LIMIT: u32 = 30;
/// The line in Caddy's configuration that brings in ours.
const IMPORT: &str = "import sentinel.caddyfile";

/// Caddy's configuration for this site.
pub fn caddyfile(site: &Site) -> String {
    // A site named without a scheme is served with a certificate.
    let address = site.url.strip_prefix("https://").unwrap_or(&site.url);
    let text: Vec<&str> = CADDYFILE
        .lines()
        .skip_while(|line| line.starts_with('#'))
        .collect();
    text.join("\n").replace(EXAMPLE, address)
}

pub fn write(layout: &Layout, site: &Site) -> Result<()> {
    let dir = layout.conf.join("proxy");
    directory(&dir, 0o755)?;
    replace(&dir.join("Caddyfile"), caddyfile(site).as_bytes(), 0o644)?;
    let nginx = NGINX.replace(EXAMPLE, site.name());
    replace(&dir.join("nginx.conf"), nginx.as_bytes(), 0o644)?;
    let dir = dir.join("coolify");
    directory(&dir, 0o755)?;
    let traefik = TRAEFIK.replace(EXAMPLE, site.name());
    replace(&dir.join("sentinel.yaml"), traefik.as_bytes(), 0o644)?;
    let caddy = caddyfile(site).replace("127.0.0.1", GATEWAY);
    replace(&dir.join("sentinel.caddy"), caddy.as_bytes(), 0o644)?;
    for (name, text) in BRIDGE {
        replace(&dir.join(name), text.as_bytes(), 0o644)?;
    }
    Ok(())
}

/// Adds the site to Caddy. What Caddy serves already stays.
pub fn set_up(layout: &Layout, host: &mut dyn Host, site: &Site) -> Result<()> {
    let dir = layout.root.join("etc/caddy");
    let main = dir.join("Caddyfile");
    fs::create_dir_all(&dir).map_err(at("create", &dir))?;
    replace(
        &dir.join("sentinel.caddyfile"),
        caddyfile(site).as_bytes(),
        0o644,
    )?;
    let mut text = match fs::read_to_string(&main) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => String::new(),
        text => text.map_err(at("read", &main))?,
    };
    if !text.lines().any(|line| line.trim() == IMPORT) {
        if !text.is_empty() && !text.ends_with('\n') {
            text.push('\n');
        }
        text.push_str(IMPORT);
        text.push('\n');
        replace(&main, text.as_bytes(), 0o644)?;
    }
    let main = main.display().to_string();
    // Caddy makes a directory in the home of whoever runs it, even for a check.
    let home = format!("HOME={}", layout.prefix.display());
    must(
        host,
        &[
            "env",
            &home,
            "caddy",
            "validate",
            "--adapter",
            "caddyfile",
            "--config",
            &main,
        ],
    )?;
    if packages::has(layout, "semanage") {
        // Caddy's administration port. Its package allows it only when `semanage` was there first, and otherwise SELinux
        // ends Caddy at its start. Fails where the port is allowed already. An uninstall leaves it, as it leaves Caddy:
        // Caddy could not start again without it, and its package takes it back when that is removed.
        host.run(&[
            "semanage",
            "port",
            "--add",
            "--type",
            "http_port_t",
            "--proto",
            "tcp",
            "2019",
        ]);
    }
    must(host, &["systemctl", "enable", "--quiet", "caddy"])?;
    must(host, &["systemctl", "reload-or-restart", "caddy"])?;
    // Caddy tells systemd that it is ready before it opens a port, so its start succeeds even when it ends at once.
    let port = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), site.port());
    let answers = release::wait(host, CADDY_LIMIT, |host| {
        if release::show(host, "caddy").state == "failed" {
            return Some(Err(release::last_words(host, "caddy")));
        }
        (!host.free(port)).then_some(Ok(()))
    });
    match answers {
        Some(Ok(())) => Ok(()),
        Some(Err(why)) => Err(Failure::failed(format!("Caddy does not start:\n{why}"))),
        None => {
            go_on(host)?;
            Err(Failure::failed(format!(
                "Caddy does not listen on port {}; see `journalctl --unit caddy`",
                port.port()
            )))
        }
    }
}

/// Takes the site out of Caddy again, if this installation put it there.
pub fn take_down(layout: &Layout, host: &mut dyn Host, state: &State) {
    if state.get(State::PROXY).is_none() {
        return;
    }
    let dir = layout.root.join("etc/caddy");
    let main = dir.join("Caddyfile");
    if let Ok(text) = fs::read_to_string(&main) {
        let rest: String = text
            .split_inclusive('\n')
            .filter(|line| line.trim() != IMPORT)
            .collect();
        if rest.is_empty() {
            let _ = fs::remove_file(&main);
        } else if rest != text {
            let _ = replace(&main, rest.as_bytes(), 0o644);
        }
    }
    let site = dir.join("sentinel.caddyfile");
    for path in [staged(&main), staged(&site), site] {
        let _ = fs::remove_file(path);
    }
    host.run(&["systemctl", "reload-or-restart", "caddy"]);
}
