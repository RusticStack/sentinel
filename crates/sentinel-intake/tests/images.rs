//! What a tag resolves to, against a registry that answers as the real ones do ([`registry`]).

mod registry;

use std::assert_matches;

use registry::Registry;
use sentinel_intake::images::{Error, Images, Wanted};
use sentinel_pipeline::ImageRef;

fn digest(c: char) -> String {
    format!("sha256:{}", c.to_string().repeat(64))
}

fn wanted(image: &str) -> Wanted {
    Wanted {
        image: ImageRef::parse(image).unwrap(),
        auth: None,
    }
}

#[test]
fn a_tag_is_asked_for_once_and_its_answer_stands_for_a_while() {
    let registry = Registry::start();
    registry.tag("library/rust:1", &digest('a'));
    let images = Images::of_origin(&registry.origin);
    for _ in 0..3 {
        assert_eq!(images.digest(&wanted("rust:1")), Ok(digest('a')));
    }
    let asked: Vec<String> = registry
        .requests()
        .into_iter()
        .map(|(line, _)| line)
        .collect();
    assert_eq!(asked.len(), 3, "asked, signed in, asked again: {asked:?}");
    assert!(asked[0].starts_with("HEAD /v2/library/rust/manifests/1"));
    assert!(asked[1].starts_with("GET /token?"));

    // A registry that is down does not change what was just known, and is not asked about a pinned image.
    registry.down(Some(503));
    assert_eq!(
        images.digest(&wanted("docker.io/library/rust:1")),
        Ok(digest('a'))
    );
    let pinned = format!("ghcr.io/acme/ci@{}", digest('b'));
    assert_eq!(images.digest(&wanted(&pinned)), Ok(digest('b')));
    assert!(registry.requests().is_empty());
}

#[test]
fn a_registry_that_limits_requests_is_left_alone_as_long_as_it_says() {
    let registry = Registry::start();
    registry.tag("library/rust:1", &digest('a'));
    registry.tag("library/node:1", &digest('b'));
    let images = Images::of_origin(&registry.origin);
    registry.limited("retry-after: 600\r\n");
    let pause = |image: &str| match images.digest(&wanted(image)) {
        Err(Error::Unavailable { why, pause }) => {
            assert!(
                why.contains("registry-1.docker.io limits how often"),
                "{why}"
            );
            pause.as_secs()
        }
        other => panic!("{other:?}"),
    };
    assert_eq!(pause("rust:1"), 600);
    assert_eq!(registry.requests().len(), 1);
    registry.down(None);
    // The limit is the address's, whatever the image is.
    assert!((590..=600).contains(&pause("node:1")));
    assert!(registry.requests().is_empty(), "it was asked again");
    // An account has a limit of its own.
    let mut signed_in = wanted("node:1");
    signed_in.auth = Some(br#"{"auths":{"docker.io":{"auth":"dTpw"}}}"#.to_vec());
    assert_eq!(images.digest(&signed_in), Ok(digest('b')));
}

#[test]
fn many_jobs_that_want_one_tag_at_once_ask_for_it_once() {
    let registry = Registry::start();
    registry.tag("library/rust:1", &digest('a'));
    let images = Images::of_origin(&registry.origin);
    std::thread::scope(|scope| {
        for _ in 0..20 {
            scope.spawn(|| assert_eq!(images.digest(&wanted("rust:1")), Ok(digest('a'))));
        }
    });
    assert_eq!(registry.requests().len(), 3, "asked, signed in, asked");
}

#[test]
fn an_absent_tag_is_a_refusal_and_a_silent_registry_is_not() {
    let registry = Registry::start();
    registry.tag("acme/ci:v1", &digest('a'));
    let images = Images::of_origin(&registry.origin);
    let refused = |image: &str| match images.digest(&wanted(image)) {
        Err(Error::Refused(why)) => why,
        other => panic!("{image}: {other:?}"),
    };
    assert_eq!(
        refused("ghcr.io/acme/ci:v2"),
        "ghcr.io has no tag `v2` of it"
    );
    for status in [429, 500, 503] {
        registry.down(Some(status));
        assert_matches!(
            images.digest(&wanted("ghcr.io/acme/ci:v1")),
            Err(Error::Unavailable { .. }),
            "{status}"
        );
    }
    let nobody = Images::of_origin("http://127.0.0.1:9");
    assert_matches!(
        nobody.digest(&wanted("ghcr.io/acme/ci")),
        Err(Error::Unavailable { .. })
    );
}

#[test]
fn a_private_image_needs_the_credential_and_no_one_else_learns_its_digest() {
    let registry = Registry::start();
    registry.tag("acme/secret:v1", &digest('c'));
    registry.private("acme/secret", "dTpw");
    let images = Images::of_origin(&registry.origin);
    let with = |auth: &str| {
        let mut wanted = wanted("ghcr.io/acme/secret:v1");
        let file = format!(r#"{{"auths":{{"ghcr.io":{{"auth":"{auth}"}}}}}}"#);
        wanted.auth = Some(file.into_bytes());
        wanted
    };
    assert_eq!(images.digest(&with("dTpw")), Ok(digest('c')));
    assert!(
        registry
            .requests()
            .iter()
            .all(|(line, sent)| line.contains("/token?") == (sent.as_deref() == Some("Basic dTpw"))),
        "the credential goes to the sign-in alone"
    );
    let Err(Error::Refused(why)) = images.digest(&wanted("ghcr.io/acme/secret:v1")) else {
        panic!("an anonymous caller was answered from what another one may see");
    };
    assert!(why.contains("registry_auth"), "{why}");
    let Err(Error::Refused(why)) = images.digest(&with("d3Jvbmc=")) else {
        panic!("a wrong credential was accepted");
    };
    assert!(why.contains("registry_auth"), "{why}");
}

#[test]
fn a_registry_that_does_not_state_the_digest_is_read() {
    let registry = Registry::start();
    registry.tag("acme/ci:v1", &digest('a'));
    registry.silent();
    let images = Images::of_origin(&registry.origin);
    // sha256 of the manifest's bytes.
    let hash = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, registry::MANIFEST.as_bytes());
    let hex: String = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        images.digest(&wanted("ghcr.io/acme/ci:v1")),
        Ok(format!("sha256:{hex}"))
    );
}

#[test]
fn several_images_are_answered_in_order() {
    let registry = Registry::start();
    let letters = ['1', '2', '3', '4', '5', '6', '7', '8', '9', 'a'];
    for letter in letters {
        registry.tag(&format!("acme/{letter}:v1"), &digest(letter));
    }
    let images = Images::of_origin(&registry.origin);
    let asked: Vec<Wanted> = letters
        .iter()
        .map(|letter| wanted(&format!("ghcr.io/acme/{letter}:v1")))
        .collect();
    let answers: Vec<String> = images
        .digests(&asked)
        .into_iter()
        .map(Result::unwrap)
        .collect();
    assert_eq!(answers, letters.map(digest));
}

/// The registries themselves: `cargo nextest run -p sentinel-intake --test images --run-ignored only`.
#[test]
#[ignore = "asks public registries over the internet"]
fn the_public_registries_answer() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metadata.sqlite");
    let store = sentinel_store::Store::open(path, sentinel_store::Durability::Normal).unwrap();
    let images = Images::of_store(std::sync::Arc::new(store));
    for image in [
        "rust:1",
        "oven/bun:1",
        "node:lts",
        "ghcr.io/astral-sh/uv:python3.14-trixie",
        "mcr.microsoft.com/dotnet/sdk:10.0",
        "quay.io/podman/stable",
        "registry.k8s.io/pause:3.9",
        "registry.gitlab.com/gitlab-org/gitlab-runner:latest",
    ] {
        let found = images.digest(&wanted(image));
        println!("{image}: {found:?}");
        assert!(found.is_ok(), "{image}: {found:?}");
    }
    let absent = images.digest(&wanted("rust:no-such-tag"));
    assert_matches!(absent, Err(Error::Refused(_)), "{absent:?}");
    let private = images.digest(&wanted("ghcr.io/sentinel-no-such-owner/x"));
    assert_matches!(private, Err(Error::Refused(_)), "{private:?}");
}
