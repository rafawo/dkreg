// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! The client against a fake registry, without using the network.

mod fake;

use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

use dkreg::{Credentials, Descriptor, Digest, Error, Manifest, Platform, media_type};
use fake::{Fake, Range};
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
    assert_eq!(image.digest(), new.digest);
    assert_eq!(image.index_digest(), Some(index));
    assert_eq!(image.layers().len(), 2);
    assert_eq!(image.layers()[0].digest(), Digest::of(b"base"));
    assert_eq!(image.layers()[1].diff_id(), Digest::of(b"tar of update"));

    let image = client
        .resolve(&name, &Platform::windows_amd64().build(20348))
        .unwrap();
    assert_eq!(image.digest(), old.digest);

    let error = client.resolve(&name, &Platform::linux_amd64()).unwrap_err();
    assert!(matches!(error, Error::NoMatchingPlatform { available, .. } if available.len() == 2));
}

#[test]
fn resolves_a_tag_without_an_index() {
    let fake = Fake::start();
    let entry = fake.add_image(Some("1"), "10.0.26100.2", &[b"base"]);
    let (client, name) = (fake.client(), fake.name("a:1"));
    let image = client.resolve(&name, &Platform::windows_amd64()).unwrap();
    assert_eq!((image.digest(), image.index_digest()), (entry.digest, None));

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
    assert!(matches!(error, Error::AccessDenied { .. }), "{error:?}");
    let error = fake.client().open_blob(&name, &blob).unwrap_err();
    assert!(matches!(error, Error::AccessDenied { .. }), "{error:?}");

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
fn resumes_when_the_server_cannot_send_a_part() {
    for range in [
        Range::Ignored,
        Range::Mislabeled,
        Range::Refused(400),
        Range::Refused(416),
        Range::Refused(501),
    ] {
        let fake = Fake::start();
        let content = big();
        let blob = fake.add_blob(&content);
        {
            let mut state = fake.state.lock().unwrap();
            state.cut_downloads = 1;
            state.range = range;
        }
        assert!(read(&fake, &blob).unwrap() == content);
    }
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
    let mut received = Vec::new();
    let error = Error::from(reader.read_to_end(&mut received).unwrap_err());
    assert!(matches!(error, Error::DigestMismatch { .. }), "{error:?}");
    assert!(
        received.len() < content.len(),
        "the last piece is held back"
    );
    assert!(reader.read(&mut [0]).is_err(), "it must keep failing");
    assert_eq!(fake.state.lock().unwrap().storage.len(), 1, "no retry");

    // Too long and too short.
    wrong.push(0);
    fake.state.lock().unwrap().blobs.insert(key.clone(), wrong);
    let error = read(&fake, &blob).unwrap_err();
    assert!(matches!(error, Error::InvalidResponse(_)), "{error:?}");
    fake.state
        .lock()
        .unwrap()
        .blobs
        .insert(key, content[..10].to_vec());
    let error = read(&fake, &blob).unwrap_err();
    assert!(matches!(error, Error::DigestMismatch { .. }), "{error:?}");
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
    assert!(matches!(error, Error::RateLimited { .. }), "{error:?}");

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
    let error = client.catalog("a.b/evil").unwrap_err();
    assert!(matches!(error, Error::InvalidReference { .. }), "{error:?}");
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

#[test]
fn finish_checks_what_was_not_read() {
    let fake = Fake::start();
    let mut content = big();
    let blob = fake.add_blob(&content);
    let open = || {
        let mut reader = fake.client().open_blob(&fake.name("a"), &blob).unwrap();
        reader.read_exact(&mut [0; 10]).unwrap();
        reader
    };
    open().finish().unwrap();
    content[2_999_999] ^= 1;
    let key = blob.digest.to_string();
    fake.state.lock().unwrap().blobs.insert(key, content);
    let error = open().finish().unwrap_err();
    assert!(matches!(error, Error::DigestMismatch { .. }), "{error:?}");
}

#[test]
fn tries_every_other_url() {
    let fake = Fake::start();
    let mut blob = Descriptor::new("t", Digest::of(b"foreign"), 7);
    blob.urls = vec![
        "ftp://127.0.0.1/x".into(),
        "http://127.0.0.1:1/closed".into(),
        "http://[".into(),
        format!("http://{}/elsewhere", fake.storage),
    ];
    let error = fake.client().open_blob(&fake.name("a"), &blob);
    assert!(matches!(error, Err(Error::NotFound(_) | Error::Network(_))));
    let content = b"foreign".to_vec();
    let mut state = fake.state.lock().unwrap();
    state.blobs.insert("elsewhere".into(), content.clone());
    drop(state);
    assert_eq!(read(&fake, &blob).unwrap(), content);
}

#[test]
fn credentials_stay_with_their_registry() {
    let (ours, other) = (Fake::start(), Fake::start());
    let client = dkreg::Client::builder()
        .plain_http(&ours.address)
        .plain_http(&other.address)
        .credentials(&ours.address, Credentials::token("abc"))
        .build()
        .unwrap();
    for fake in [&ours, &other] {
        fake.add_image(Some("1"), "10.0.1.1", &[]);
        client.manifest(&fake.name("a:1")).unwrap();
    }
    let sent = |fake: &Fake| fake.state.lock().unwrap().registry[0].authorization.clone();
    assert_eq!(sent(&ours).as_deref(), Some("Bearer abc"));
    assert_eq!(sent(&other), None);
}

#[test]
fn uses_plain_http_only_where_allowed() {
    let fake = Fake::start();
    let client = dkreg::Client::builder().retries(0).build().unwrap();
    let error = client.manifest(&fake.name("a:1")).unwrap_err();
    assert!(matches!(error, Error::Network(_)), "{error:?}");
    assert!(fake.state.lock().unwrap().registry.is_empty());
}

#[test]
fn another_token_service_needs_permission_to_get_credentials() {
    static REQUESTS: AtomicUsize = AtomicUsize::new(0);
    // It has no certificate, so the connection fails, but only after it was made.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let service = format!("https://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        for _ in listener.incoming() {
            REQUESTS.fetch_add(1, Ordering::Relaxed);
        }
    });
    let fake = Fake::start();
    {
        let mut state = fake.state.lock().unwrap();
        state.token = Some("abc".into());
        state.realm = Some(format!("{service}/jwt/auth"));
    }
    let name = fake.name("a:1");
    let login = Credentials::basic("user", "pass");
    let builder = || {
        let builder = fake.builder().retries(0);
        builder.credentials(&fake.address, login.clone())
    };

    let error = builder().build().unwrap().manifest(&name).unwrap_err();
    let text = error.to_string();
    assert!(
        matches!(error, Error::UntrustedTokenService { .. }),
        "{error:?}"
    );
    assert!(
        text.contains(&service) && text.contains(&fake.address),
        "{text}"
    );
    assert_eq!(REQUESTS.load(Ordering::Relaxed), 0);

    let allowed = builder().token_service(&fake.address, &service);
    let error = allowed.build().unwrap().manifest(&name).unwrap_err();
    assert!(matches!(error, Error::Network(_)), "{error:?}");
    assert!(REQUESTS.load(Ordering::Relaxed) > 0);

    // Without credentials there is nothing to protect.
    REQUESTS.store(0, Ordering::Relaxed);
    let anonymous = fake.builder().retries(0).build().unwrap();
    let error = anonymous.manifest(&name).unwrap_err();
    assert!(matches!(error, Error::Network(_)), "{error:?}");
    assert!(REQUESTS.load(Ordering::Relaxed) > 0);

    // Requests that find out at the same time all may use it.
    let anonymous = fake.builder().retries(0).build().unwrap();
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let error = anonymous.manifest(&name).unwrap_err();
                assert!(matches!(error, Error::Network(_)), "{error:?}");
            });
        }
    });

    // But never over plain HTTP.
    fake.state.lock().unwrap().realm = Some("http://127.0.0.1:1/token".into());
    let error = fake.client().manifest(&name).unwrap_err();
    assert!(
        matches!(error, Error::UntrustedTokenService { .. }),
        "{error:?}"
    );
}

#[test]
fn refuses_endless_answers() {
    let fake = Fake::start();
    let huge = vec![b' '; 40 * 1024 * 1024];
    let mut state = fake.state.lock().unwrap();
    state.answers.insert("/manifests/1", (200, huge.clone()));
    state.answers.insert("/manifests/2", (400, huge));
    drop(state);
    for tag in ["a:1", "a:2"] {
        let error = fake.client().manifest(&fake.name(tag)).unwrap_err();
        assert!(matches!(error, Error::InvalidResponse(_)), "{error:?}");
    }
}

#[test]
fn refuses_endless_lists() {
    // A registry chooses the address of the next page, also one that looks like
    // a layer's.
    let fake = Fake::start();
    let mut state = fake.state.lock().unwrap();
    state.next_page = Some("/v2/a/blobs/x".into());
    let huge = vec![b' '; 40 * 1024 * 1024];
    state.answers.insert("/blobs/x", (200, huge));
    drop(state);
    let error = fake.client().tags(&fake.name("a")).unwrap_err();
    assert!(matches!(error, Error::InvalidResponse(_)), "{error:?}");

    // Pages that are large together.
    let page = format!("{{\"name\":\"a\",\"tags\":[]{}}}", " ".repeat(1024 * 1024));
    let mut state = fake.state.lock().unwrap();
    state.next_page = None;
    state.answers.insert("/blobs/x", (200, page.into()));
    state.next_page = Some("/v2/a/tags/list".into());
    drop(state);
    let error = fake.client().tags(&fake.name("a")).unwrap_err();
    assert!(matches!(error, Error::InvalidResponse(_)), "{error:?}");
}

#[test]
fn says_who_it_is() {
    let fake = Fake::start();
    let blob = fake.add_blob(b"x");
    read(&fake, &blob).unwrap();
    let state = fake.state.lock().unwrap();
    for request in state.registry.iter().chain(&state.storage) {
        let agent = request.user_agent.as_deref().unwrap_or_default();
        assert!(agent.starts_with("dkreg/"), "{agent}");
    }
}

#[test]
fn resumes_from_another_url_that_cannot_send_a_part() {
    let content = big();
    for status in [400, 416, 501] {
        let fake = Fake::start();
        let mut blob = Descriptor::new("t", Digest::of(&content), content.len() as u64);
        blob.urls = vec![format!("http://{}/elsewhere", fake.storage)];
        {
            let mut state = fake.state.lock().unwrap();
            state.blobs.insert("elsewhere".into(), content.clone());
            state.cut_downloads = 1;
            state.range = Range::Refused(status);
        }
        assert!(read(&fake, &blob).unwrap() == content);
    }
}

#[test]
fn survives_a_registry_that_restarts_during_a_download() {
    fn answer(mut stream: TcpStream, content: &[u8], length: usize) {
        let mut request = [0; 4096];
        let size = stream.read(&mut request).unwrap();
        let request = String::from_utf8_lossy(&request[..size]).to_lowercase();
        let from = request.split("range: bytes=").nth(1);
        let from = from.map(|rest| rest.split('-').next().unwrap().parse().unwrap());
        let (status, body) = match from {
            Some(from) => (206, &content[from..]),
            None => (200, content),
        };
        let size = body.len();
        let head = format!("HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {size}");
        write!(stream, "{head}\r\n\r\n").unwrap();
        stream.write_all(&body[..length.min(size)]).unwrap();
    }
    let content = vec![7; 100_000];
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let served = content.clone();
    let server = std::thread::spawn(move || {
        answer(listener.accept().unwrap().0, &served, 50_000);
        drop(listener);
        std::thread::sleep(Duration::from_secs(1));
        let listener = TcpListener::bind(address).unwrap();
        answer(listener.accept().unwrap().0, &served, usize::MAX);
    });
    let client = dkreg::Client::builder()
        .plain_http(&address.to_string())
        .retry_delay(Duration::from_millis(100))
        .build()
        .unwrap();
    let name = format!("{address}/a").parse().unwrap();
    let blob = Descriptor::new("t", Digest::of(&content), content.len() as u64);
    let mut read = Vec::new();
    let mut download = client.open_blob(&name, &blob).unwrap();
    download.read_to_end(&mut read).unwrap();
    assert!(read == content);
    server.join().unwrap();
}

#[test]
fn errors_say_what_the_registry_said() {
    let fake = Fake::start();
    let said = |status, body: &str| {
        let mut state = fake.state.lock().unwrap();
        state.answers.insert("/manifests/1", (status, body.into()));
        drop(state);
        let client = fake.builder().retries(0).build().unwrap();
        client.manifest(&fake.name("a:1")).unwrap_err().to_string()
    };
    let json = |message| json!({"errors": [{"code": "X", "message": message}]}).to_string();
    let text = said(403, &json("pay first"));
    assert!(
        text.starts_with("access denied to ") && text.ends_with(": pay first"),
        "{text}"
    );
    let text = said(429, &json("slow down"));
    assert!(
        text.starts_with("rate limited ") && text.ends_with(": slow down"),
        "{text}"
    );
    let text = said(200, "<html>sign in</html>");
    assert!(text.starts_with("invalid manifest: "), "{text}");
}

#[test]
fn a_missing_token_service_is_not_a_missing_image() {
    let fake = Fake::start();
    {
        let mut state = fake.state.lock().unwrap();
        state.token = Some("abc".into());
        state
            .answers
            .insert("/token", (404, b"nothing here".into()));
    }
    let error = fake.client().manifest(&fake.name("a:1")).unwrap_err();
    assert!(
        matches!(error, Error::Registry { status: 404, .. }),
        "{error:?}"
    );
}

#[test]
fn lists_leave_out_what_cannot_be_a_name() {
    let fake = Fake::start();
    let mut state = fake.state.lock().unwrap();
    let tags = json!({"name": "a", "tags": ["1", "\u{1b}[2J", "", "a b"]}).to_string();
    state.answers.insert("/a/tags/list", (200, tags.into()));
    let tags = json!({"name": "b", "tags": null}).to_string();
    state.answers.insert("/b/tags/list", (200, tags.into()));
    let catalog = json!({"repositories": ["a/b", "../x", "A"]}).to_string();
    state.answers.insert("/_catalog", (200, catalog.into()));
    drop(state);
    let client = fake.client();
    assert_eq!(client.tags(&fake.name("a")).unwrap(), ["1"]);
    assert!(client.tags(&fake.name("b")).unwrap().is_empty());
    assert_eq!(client.catalog(&fake.address).unwrap(), ["a/b"]);
}

#[test]
fn the_builder_refuses_what_is_not_a_registry() {
    let builder = dkreg::Client::builder;
    let token = || Credentials::token("x");
    for builder in [
        builder().credentials("https://a.b", token()),
        builder().credentials("a.b/c", token()),
        builder().plain_http("http://localhost:5000"),
        builder().token_service("a.b", "http://a.b"),
        builder().token_service("a.b", "auth.a.b"),
        builder().token_service("a.b/c", "https://a.b"),
    ] {
        let error = builder.build().unwrap_err();
        assert!(matches!(error, Error::InvalidReference { .. }), "{error:?}");
    }
    // Times that overflow somewhere below.
    let client = builder().timeout(Duration::MAX).retry_delay(Duration::MAX);
    client.build().unwrap();
}

#[test]
fn registry_names_ignore_case() {
    let fake = Fake::start();
    fake.add_image(Some("1"), "10.0.1.1", &[]);
    let port = fake.address.rsplit(':').next().unwrap();
    let client = dkreg::Client::builder()
        .plain_http(&format!("LOCALHOST:{port}"))
        .credentials(&format!("LocalHost:{port}"), Credentials::token("abc"))
        .build()
        .unwrap();
    let name = format!("localhost:{port}/a:1").parse().unwrap();
    client.manifest(&name).unwrap();
    let state = fake.state.lock().unwrap();
    assert!(state.registry[0].authorization.is_some());
}

#[test]
fn gives_up_early_if_nobody_listens() {
    let client = dkreg::Client::builder()
        .plain_http("127.0.0.1:1")
        .retry_delay(Duration::from_millis(500));
    let start = Instant::now();
    let name = "127.0.0.1:1/a".parse().unwrap();
    client.build().unwrap().manifest(&name).unwrap_err();
    // Two waits take 1.5 seconds and five take 15.5. Windows also needs two
    // seconds to notice that a port is closed.
    assert!(start.elapsed() < Duration::from_secs(12));
}
