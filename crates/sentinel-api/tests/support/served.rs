//! The routes the router matches, read from the match arms of its modules
//! (`("GET" | "POST", ["api", "v1", slug, ...])`) as `METHOD /segments` with every parameter written `{}`.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

pub fn read(path: &str) -> String {
    let full = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(path);
    fs::read_to_string(&full).unwrap_or_else(|e| panic!("{}: {e}", full.display()))
}

/// Everything before the unit tests of a source file.
pub fn production(source: &str) -> &str {
    source
        .find("#[cfg(test)]")
        .map_or(source, |end| &source[..end])
}

/// Quoted literals in `text`, in order.
fn literals(text: &str) -> Vec<String> {
    text.split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// Split at top-level commas (not inside parentheses).
fn top_level(inner: &str) -> Vec<&str> {
    let (mut depth, mut start, mut out) = (0usize, 0usize, Vec::new());
    for (at, c) in inner.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(inner[start..at].trim());
                start = at + 1;
            }
            _ => {}
        }
    }
    out.push(inner[start..].trim());
    out.retain(|piece| !piece.is_empty());
    out
}

/// Every method and every spelling of the segments, as `METHOD /a/b`.
pub fn expand(methods: &[String], alternatives: &[Vec<String>], into: &mut BTreeSet<String>) {
    let mut paths = vec![String::new()];
    for options in alternatives {
        paths = paths
            .iter()
            .flat_map(|path| options.iter().map(move |o| format!("{path}/{o}")))
            .collect();
    }
    for method in methods {
        for path in &paths {
            into.insert(format!("{method} {path}"));
        }
    }
}

struct Cursor<'a> {
    source: &'a str,
    at: usize,
}

impl Cursor<'_> {
    fn skip(&mut self) {
        while self
            .source
            .as_bytes()
            .get(self.at)
            .is_some_and(u8::is_ascii_whitespace)
        {
            self.at += 1;
        }
    }

    fn eat(&mut self, byte: u8) -> bool {
        self.skip();
        let hit = self.source.as_bytes().get(self.at) == Some(&byte);
        self.at += usize::from(hit);
        hit
    }

    fn quoted(&mut self) -> Option<String> {
        self.skip();
        if self.source.as_bytes().get(self.at) != Some(&b'"') {
            return None;
        }
        let end = self.source[self.at + 1..].find('"')? + self.at + 1;
        let text = self.source[self.at + 1..end].to_owned();
        self.at = end + 1;
        Some(text)
    }
}

/// Parse `( ["kind",] METHODS, [segments] )` tuples; `prefix` precedes the kind and the segments.
/// A tuple whose segments end in `rest @ ..` is a dispatcher to another module and is skipped:
/// that module is read with its own prefix.
pub fn arms(source: &str, prefix: &[&str], into: &mut BTreeSet<String>) {
    for (open, _) in source.match_indices('(') {
        let mut cursor = Cursor {
            source,
            at: open + 1,
        };
        let mut kind = None;
        let mut methods = Vec::new();
        while let Some(text) = cursor.quoted() {
            if text.chars().all(|c| c.is_ascii_uppercase()) {
                methods.push(text);
                if cursor.eat(b'|') {
                    continue;
                }
                break;
            }
            let lower = text.chars().all(|c| c.is_ascii_lowercase() || c == '-');
            if methods.is_empty() && kind.is_none() && lower && cursor.eat(b',') {
                kind = Some(text);
                continue;
            }
            methods.clear();
            break;
        }
        if methods.is_empty() || !cursor.eat(b',') || !cursor.eat(b'[') {
            continue;
        }
        let Some(close) = source[cursor.at..].find(']') else {
            continue;
        };
        let inner = &source[cursor.at..cursor.at + close];
        cursor.at += close + 1;
        cursor.eat(b',');
        if !cursor.eat(b')') {
            continue;
        }
        let mut alternatives: Vec<Vec<String>> = prefix
            .iter()
            .map(|segment| vec![(*segment).to_owned()])
            .collect();
        alternatives.extend(kind.map(|k| vec![k]));
        let mut dispatcher = false;
        for piece in top_level(inner) {
            if piece.ends_with("@ ..") {
                dispatcher = true;
                break;
            }
            let options = literals(piece);
            alternatives.push(if options.is_empty() {
                vec!["{}".into()]
            } else {
                options
            });
        }
        if !dispatcher {
            expand(&methods, &alternatives, into);
        }
    }
}

/// Dispatchers whose arms are relative to a parent route and are read with their own prefix
/// below; every other file under `src` is read as an absolute dispatcher.
pub const RELATIVE: &[&str] = &["src/secret_routes.rs", "src/oauth/service.rs"];

/// Every `.rs` file under `src` as (path relative to the crate, text before its unit tests),
/// sorted by path, so a router module added anywhere is read without being listed here.
pub fn sources() -> Vec<(String, String)> {
    fn walk(dir: &Path, found: &mut Vec<PathBuf>) {
        let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
        for entry in entries {
            let path = entry.expect("a directory entry").path();
            if path.is_dir() {
                walk(&path, found);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                found.push(path);
            }
        }
    }
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    walk(&root.join("src"), &mut files);
    let mut sources: Vec<(String, String)> = files
        .into_iter()
        .map(|path| {
            let relative = path
                .strip_prefix(&root)
                .expect("a file under the crate")
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/");
            let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{relative}: {e}"));
            let text = production(&text).to_owned();
            (relative, text)
        })
        .collect();
    sources.sort();
    sources
}

pub fn served() -> BTreeSet<String> {
    let mut routes = BTreeSet::new();
    for (file, text) in sources() {
        if !RELATIVE.contains(&file.as_str()) {
            arms(&text, &[], &mut routes);
        }
    }
    // Relative dispatchers: the tenant secret routes are `(kind, method, rest)` under a tenant.
    arms(
        production(&read("src/secret_routes.rs")),
        &["api", "v1", "tenants", "{}"],
        &mut routes,
    );
    // `oauth/service.rs` holds two dispatchers: grants, then a tenant's service accounts.
    let service = read("src/oauth/service.rs");
    let service = production(&service);
    let split = service
        .find("pub(crate) fn accounts")
        .expect("service accounts dispatcher");
    arms(&service[..split], &["api", "v1", "grants"], &mut routes);
    arms(
        &service[split..],
        &["api", "v1", "tenants", "{}", "service-accounts"],
        &mut routes,
    );
    // The `.well-known` arms match `rest @ ..` behind a guard; the guards name the paths.
    let oauth = read("src/oauth/mod.rs");
    for guard in [
        "\"oauth-authorization-server\", rest @ ..",
        "rest == [\"api\", \"v1\"]",
        "rest == [\"mcp\"]",
    ] {
        assert!(oauth.contains(guard), "oauth/mod.rs no longer has {guard}");
    }
    routes.insert("GET /.well-known/oauth-authorization-server".into());
    for resource in ["api/v1", "mcp"] {
        routes.insert(format!(
            "GET /.well-known/oauth-protected-resource/{resource}"
        ));
    }
    routes
}
