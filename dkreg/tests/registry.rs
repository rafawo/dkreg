// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! The client against a fake registry, without using the network.

mod fake;

use std::io::Read;

use dkreg::{Credentials, Descriptor, Digest, Error, Manifest, Platform, media_type};
use fake::Fake;
use serde_json::json;

fn big() -> Vec<u8> {
    (0..3_000_000u32)
        .map(|i| (i.wrapping_mul(i) >> 7) as u8)
        .collect()
}

fn read(fake: &Fake, blob: &Descriptor) -> dkreg::Result<Vec<u8>> {
    let mut content = Vec::new();
    let mut reader = fake.client().open_blob(&fake.name("a:1"), blob)?;
    reader.read_to_end(&mut content)?;
    Ok(content)
}

#[test]
fn resolves_the_requested_windows_version() {
    let fake = Fake::start();
    let old = fake.add_image(None, "10.0.20348.1", &[b"old"]);
    let new = fake.add_image(None, "10.0.26100.2", &[b"base", b"update"]);
    let index = fake.add_manifest(
        Some("1"),
        &json!({"schemaVersion": 2, "mediaType": media_type::DOCKER_INDEX, "manifests": [old, new]}),
    );
    let (client, name) = (fake.client(), fake.name("win/a:1"));

    let image = client
        .resolve(&name, &Platform::windows_amd64().build(26100))
        .unwrap();
    assert_eq!(*image.digest(), new.digest);
    assert_eq!(image.index_digest(), Some(&index));
    assert_eq!(image.layers().len(), 2);
    assert_eq!(*image.layers()[0].digest(), Digest::of(b"base"));
    assert_eq!(*image.layers()[1].diff_id(), Digest::of(b"tar of update"));

    let image = client
        .resolve(&name, &Platform::windows_amd64().build(20348))
        .unwrap();
    assert_eq!(*image.digest(), old.digest);

    let error = client.resolve(&name, &Platform::linux_amd64()).unwrap_err();
    assert!(matches!(error, Error::NoMatchingPlatform { available, .. } if available.len() == 2));
}

#[test]
fn resolves_a_tag_without_an_index() {
    let fake = Fake::start();
    let entry = fake.add_image(Some("1"), "10.0.26100.2", &[b"base"]);
    let (client, name) = (fake.client(), fake.name("a:1"));
    let image = client.resolve(&name, &Platform::windows_amd64()).unwrap();
    assert_eq!(
        (image.digest(), image.index_digest()),
        (&entry.digest, None)
    );

    let error = client
        .resolve(&name, &Platform::windows_amd64().build(1))
        .unwrap_err();
    assert!(matches!(error, Error::NoMatchingPlatform { .. }));
}

#[test]
fn exchanges_credentials_for_a_token() {
    let fake = Fake::start();
    let blob = fake.add_blob(b"secret");
    fake.add_image(Some("1"), "10.0.1.1", &[b"base"]);
    {
        let mut state = fake.state.lock().unwrap();
        state.token = Some("abc".into());
        state.login = Some("Basic dXNlcjpwYXNz".into()); // user:pass
    }
    let name = fake.name("a:1");
    let client = fake
        .builder()
        .credentials(&fake.address, Credentials::basic("user", "pass"))
        .build()
        .unwrap();
    client.manifest(&name).unwrap();
    client.open_blob(&name, &blob).unwrap();
    client.tags(&name).unwrap();
    client.catalog(&fake.address).unwrap();

    let error = fake.client().manifest(&name).unwrap_err();
    assert!(matches!(error, Error::AccessDenied(_)), "{error:?}");
    let error = fake.client().open_blob(&name, &blob).unwrap_err();
    assert!(matches!(error, Error::AccessDenied(_)), "{error:?}");

    // The token itself also works, and never reaches the storage host.
    let client = fake
        .builder()
        .credentials(&fake.address, Credentials::token("abc"))
        .build()
        .unwrap();
    client.open_blob(&name, &blob).unwrap();
    let state = fake.state.lock().unwrap();
    assert_eq!(state.storage.len(), 2);
    assert!(state.storage.iter().all(|r| r.authorization.is_none()));
}

#[test]
fn other_urls_get_no_credentials() {
    let fake = Fake::start();
    let mut blob = Descriptor::new("t", Digest::of(b"foreign"), 7);
    blob.urls = vec![
        format!("http://{}/missing", fake.storage),
        format!("http://{}/elsewhere", fake.storage),
    ];
    let foreign = b"foreign".to_vec();
    fake.state
        .lock()
        .unwrap()
        .blobs
        .insert("elsewhere".into(), foreign.clone());
    let client = fake
        .builder()
        .credentials(&fake.address, Credentials::token("abc"))
        .build()
        .unwrap();
    let mut content = Vec::new();
    let mut reader = client.open_blob(&fake.name("a"), &blob).unwrap();
    reader.read_to_end(&mut content).unwrap();
    assert_eq!(content, foreign);
    let state = fake.state.lock().unwrap();
    assert!(state.registry.iter().any(|r| r.authorization.is_some()));
    assert_eq!(state.storage.len(), 2);
    assert!(state.storage.iter().all(|r| r.authorization.is_none()));
}

#[test]
fn resumes_broken_downloads() {
    let fake = Fake::start();
    let content = big();
    let blob = fake.add_blob(&content);
    fake.state.lock().unwrap().cut_downloads = 3;
    assert!(read(&fake, &blob).unwrap() == content);
    let state = fake.state.lock().unwrap();
    let ranges: Vec<_> = state.storage.iter().map(|r| r.range.as_deref()).collect();
    assert_eq!(ranges[0], None);
    assert_eq!(ranges[1], Some("bytes=1500000-"));
    assert_eq!(ranges.len(), 4);
}

#[test]
fn resumes_when_the_server_ignores_ranges() {
    let fake = Fake::start();
    let content = big();
    let blob = fake.add_blob(&content);
    {
        let mut state = fake.state.lock().unwrap();
        state.cut_downloads = 1;
        state.ignore_range = true;
    }
    assert!(read(&fake, &blob).unwrap() == content);
}

#[test]
fn detects_wrong_content() {
    let fake = Fake::start();
    let content = big();
    let blob = fake.add_blob(&content);
    let mut wrong = content.clone();
    wrong[2_999_999] ^= 1;
    let key = blob.digest.to_string();
    fake.state
        .lock()
        .unwrap()
        .blobs
        .insert(key.clone(), wrong.clone());

    let mut reader = fake.client().open_blob(&fake.name("a"), &blob).unwrap();
    let error = Error::from(reader.read_to_end(&mut Vec::new()).unwrap_err());
    assert!(matches!(error, Error::DigestMismatch { .. }), "{error:?}");
    assert!(reader.read(&mut [0]).is_err(), "it must keep failing");
    assert_eq!(fake.state.lock().unwrap().storage.len(), 1, "no retry");

    // Too long and too short.
    wrong.push(0);
    fake.state.lock().unwrap().blobs.insert(key.clone(), wrong);
    assert!(read(&fake, &blob).is_err());
    fake.state
        .lock()
        .unwrap()
        .blobs
        .insert(key, content[..10].to_vec());
    assert!(read(&fake, &blob).is_err());
}

#[test]
fn retries_only_temporary_failures() {
    let fake = Fake::start();
    fake.add_image(Some("1"), "10.0.1.1", &[]);
    let name = fake.name("a:1");
    for (failures, status) in [(5, 503), (5, 429)] {
        fake.state.lock().unwrap().fail_first = (failures, status);
        fake.client().manifest(&name).unwrap();
    }
    fake.state.lock().unwrap().fail_first = (6, 429);
    let error = fake.client().manifest(&name).unwrap_err();
    assert!(matches!(error, Error::RateLimited(_)), "{error:?}");

    fake.state.lock().unwrap().registry.clear();
    let error = fake.client().manifest(&fake.name("a:missing")).unwrap_err();
    assert!(matches!(error, Error::NotFound(_)), "{error:?}");
    let error = fake
        .client()
        .open_blob(&name, &Descriptor::new("t", Digest::of(b"?"), 1))
        .unwrap_err();
    assert!(matches!(error, Error::NotFound(_)), "{error:?}");
    assert_eq!(fake.state.lock().unwrap().registry.len(), 2);
}

#[test]
fn checks_the_digest_of_a_pinned_manifest() {
    let fake = Fake::start();
    fake.add_image(Some("1"), "10.0.1.1", &[]);
    let other = Digest::of(b"other");
    {
        let mut state = fake.state.lock().unwrap();
        let body = state.manifests["1"].clone();
        state.manifests.insert(other.to_string(), body);
    }
    let error = fake
        .client()
        .manifest(&fake.name("a").with_digest(other))
        .unwrap_err();
    assert!(matches!(error, Error::DigestMismatch { .. }), "{error:?}");
}

#[test]
fn lists_every_page() {
    let fake = Fake::start();
    let client = fake.client();
    assert_eq!(client.tags(&fake.name("a")).unwrap(), ["1", "2", "3"]);
    assert_eq!(client.catalog(&fake.address).unwrap(), ["a", "b/c"]);
    assert!(client.catalog("a.b/evil").is_err());
}

#[test]
fn works_inside_async_code() {
    let fake = Fake::start();
    fake.add_image(Some("1"), "10.0.1.1", &[]);
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let manifest = runtime.block_on(async { fake.client().manifest(&fake.name("a:1")) });
    assert!(matches!(manifest.unwrap().manifest, Manifest::Image(_)));
}

#[test]
fn unreachable_registry_is_a_network_error() {
    let client = dkreg::Client::builder()
        .plain_http("127.0.0.1:1")
        .retries(0);
    let name = "127.0.0.1:1/a".parse().unwrap();
    let error = client.build().unwrap().manifest(&name).unwrap_err();
    assert!(matches!(error, Error::Network(_)), "{error:?}");
}

#[test]
fn debug_output_hides_secrets() {
    let builder = dkreg::Client::builder()
        .credentials("a.b", Credentials::basic("user", "hunter2"))
        .credentials("c.d", Credentials::token("hunter3"));
    let text = format!("{builder:?}");
    assert!(text.contains("user") && !text.contains("hunter"), "{text}");
}
