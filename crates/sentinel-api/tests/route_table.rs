//! The `docs/api.md` route tables against the routes the router matches.
//!
//! Both sides are read as text: the match arms of the router modules (`("GET" | "POST", ["api",
//! "v1", slug, ...])`) and the first cell of every table row under "Routes". Each is reduced to
//! `METHOD /segments` with every parameter written `{}`, so a route that is documented but not
//! served, served but not documented, or documented under another method fails here.

use std::collections::BTreeSet;

#[path = "support/served.rs"]
mod served;

use served::{RELATIVE, arms, expand, read, served, sources};

/// Whether a source file holds a router dispatcher: `match (method, parts)` or the relative
/// `match (kind, method, rest)`.
fn has_dispatcher(text: &str) -> bool {
    text.contains("match (method,") || text.contains("match (kind, method,")
}

/// The methods in `text` (`GET`, `GET|PUT`, `POST, GET`), when it is nothing else.
fn methods_of(text: &str) -> Option<Vec<String>> {
    let methods: Vec<String> = text
        .split(['|', ','])
        .map(str::trim)
        .filter(|m| !m.is_empty())
        .map(str::to_owned)
        .collect();
    (!methods.is_empty()
        && methods
            .iter()
            .all(|m| m.chars().all(|c| c.is_ascii_uppercase())))
    .then_some(methods)
}

/// The `METHOD /path` set the "Routes" tables of `docs/api.md` document.
fn documented() -> BTreeSet<String> {
    let docs = read("../../docs/api.md");
    let start = docs.find("\n## Routes").expect("Routes section");
    let end = docs[start + 1..]
        .find("\n## ")
        .map_or(docs.len(), |at| start + 1 + at);
    let mut routes = BTreeSet::new();
    for line in docs[start..end].lines() {
        let Some(cell) = line
            .strip_prefix("| `")
            .and_then(|rest| rest.split('`').next())
        else {
            continue;
        };
        let cell = cell.replace("\\|", "|");
        // `GET /x`, `GET\|PUT /x` or `POST, GET, DELETE /mcp`: the path starts at the first `/`.
        let Some(slash) = cell.find(" /") else {
            continue;
        };
        let Some(methods) = methods_of(&cell[..slash]) else {
            continue;
        };
        let path = cell[slash + 1..].split('?').next().unwrap_or_default();
        let mut segments: Vec<&str> = path.trim_matches('/').split('/').collect();
        // `dl` is served outside `/api/v1` on purpose: a download link is handed to a browser or a tool, not called
        // as part of the authenticated API surface.
        if !["oauth", ".well-known", "device", "mcp", "auth", "dl"].contains(&segments[0]) {
            segments.splice(0..0, ["api", "v1"]);
        }
        let alternatives: Vec<Vec<String>> = segments
            .iter()
            .map(|segment| {
                if segment.starts_with('{') {
                    vec!["{}".to_owned()]
                } else {
                    segment.split('|').map(str::to_owned).collect()
                }
            })
            .collect();
        expand(&methods, &alternatives, &mut routes);
        if line.contains("(also `/metrics` outside `/api/v1`)") {
            routes.insert("GET /metrics".into());
        }
    }
    routes
}

#[test]
fn the_api_doc_lists_exactly_the_routes_the_router_serves() {
    let (served, documented) = (served(), documented());
    assert!(
        served.len() > 100 && documented.len() > 100,
        "the extraction found {} served and {} documented routes",
        served.len(),
        documented.len()
    );
    let undocumented: Vec<_> = served.difference(&documented).collect();
    let unserved: Vec<_> = documented.difference(&served).collect();
    assert!(
        undocumented.is_empty() && unserved.is_empty(),
        "served but not in docs/api.md: {undocumented:#?}\ndocumented but not served: {unserved:#?}"
    );
}

#[test]
fn every_router_module_is_read_by_the_route_table_test() {
    let sources = sources();
    assert!(
        sources.len() > 20,
        "the walk of src found {} files",
        sources.len()
    );
    let mut routers = Vec::new();
    for (file, text) in &sources {
        if !has_dispatcher(text) {
            continue;
        }
        routers.push(file.as_str());
        if RELATIVE.contains(&file.as_str()) {
            continue;
        }
        // Read as an absolute dispatcher, it must yield routes: a module whose arms the
        // extraction cannot parse would otherwise escape the check silently.
        let mut found = BTreeSet::new();
        arms(text, &[], &mut found);
        assert!(
            !found.is_empty(),
            "{file} holds a router dispatcher but the extraction reads no route from it; teach route_table.rs its arm shape or list it in RELATIVE"
        );
    }
    for relative in RELATIVE {
        assert!(
            routers.contains(relative),
            "{relative} is listed in RELATIVE but is no longer a dispatcher"
        );
    }
    // The modules that carry the tricky shapes are reached by the walk.
    for known in [
        "src/routes.rs",
        "src/github_app.rs",
        "src/routes/worker_enrollment.rs",
        "src/oauth/mod.rs",
    ] {
        assert!(routers.contains(&known), "{known} is not found as a router");
    }
    let served = served();
    for route in [
        "POST /api/v1/github/app/manifest",
        "POST /api/v1/tenants/{}/github/installation-url",
    ] {
        assert!(served.contains(route), "{route} is not extracted");
    }
}

/// A slug is easy to guess. Looked up on its own, and the caller's membership after it, a name that is taken takes one
/// question more to refuse than one that is not.
#[test]
fn no_route_looks_an_organization_up_before_it_asks_who_is_asking() {
    let found: Vec<String> = sources()
        .into_iter()
        .filter(|(_, text)| text.contains("lookup::tenant_by_slug"))
        .map(|(file, _)| file)
        .collect();
    assert_eq!(found, [""; 0], "use auth::member_tenant_by_slug");
}

#[test]
fn the_extraction_reads_the_arm_shapes_the_router_uses() {
    let mut found = BTreeSet::new();
    arms(
        r#"match (m, p) {
            ("GET" | "POST", ["api", "v1", slug, "x"]) => a,
            (
                "POST",
                [
                    "api",
                    user,
                    action @ ("approve" | "reject"),
                ],
            ) => b,
            (_, ["api", "v1", "grants", rest @ ..]) => c,
            ("secrets", "GET", [name, "allow"]) => d,
        }"#,
        &["t"],
        &mut found,
    );
    let expected: BTreeSet<String> = [
        "GET /t/api/v1/{}/x",
        "POST /t/api/v1/{}/x",
        "POST /t/api/{}/approve",
        "POST /t/api/{}/reject",
        "GET /t/secrets/{}/allow",
    ]
    .map(str::to_owned)
    .into();
    assert_eq!(found, expected);
}
