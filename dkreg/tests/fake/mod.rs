// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! A small registry on a local port, and a second server that plays the
//! storage host that real registries redirect downloads to.

// Each test program uses a different part of it.
#![allow(dead_code)]

use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
    time::Duration,
};

use dkreg::{Client, ClientBuilder, Descriptor, Digest, ImageRef, media_type};
use serde_json::json;

/// What the storage host does if it is asked for a part.
#[derive(Clone, Copy, Default)]
pub enum Range {
    #[default]
    Works,
    /// Sends everything.
    Ignored,
    /// Sends everything, and says that it is a part.
    Mislabeled,
    Refused(u16),
}

pub struct Request {
    pub path: String,
    pub authorization: Option<String>,
    pub range: Option<String>,
    pub user_agent: Option<String>,
}

#[derive(Default)]
pub struct State {
    pub blobs: HashMap<String, Vec<u8>>,
    pub manifests: HashMap<String, Vec<u8>>,
    /// The `Authorization` header that the token service accepts.
    pub login: Option<String>,
    /// Require a token on every request.
    pub token: Option<String>,
    /// Answer this many requests with this status first.
    pub fail_first: (usize, u16),
    /// Close this many blob downloads halfway.
    pub cut_downloads: usize,
    pub range: Range,
    /// Send half of this blob and the rest after this time.
    pub stall: Option<(Digest, Duration)>,
    /// Where the token service is, if not here.
    pub realm: Option<String>,
    /// Instead of what the registry would answer for a path that ends like this.
    pub answers: HashMap<&'static str, (u16, Vec<u8>)>,
    /// The next page of every list of tags, instead of a second page.
    pub next_page: Option<String>,
    pub registry: Vec<Request>,
    pub storage: Vec<Request>,
}

pub struct Fake {
    pub address: String,
    pub storage: String,
    pub state: Arc<Mutex<State>>,
}

struct Reply {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
    /// Send only this much of the body.
    cut: Option<usize>,
    /// Or send that much first, and the rest after this time.
    stall: Option<Duration>,
}

fn reply(status: u16, body: impl Into<Vec<u8>>) -> Reply {
    Reply {
        status,
        headers: Vec::new(),
        body: body.into(),
        cut: None,
        stall: None,
    }
}

fn error(status: u16) -> Reply {
    reply(status, r#"{"errors":[{"code":"UNKNOWN","message":"no"}]}"#)
}

fn serve(handler: impl Fn(Request) -> Reply + Send + Sync + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();
    let handler = Arc::new(handler);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let handler = handler.clone();
            std::thread::spawn(move || answer(stream, &*handler));
        }
    });
    address
}

fn answer(mut stream: TcpStream, handler: &dyn Fn(Request) -> Reply) -> Option<()> {
    let mut lines = BufReader::new(stream.try_clone().ok()?).lines();
    let path = lines.next()?.ok()?.split(' ').nth(1)?.to_owned();
    let mut headers = HashMap::new();
    for line in lines {
        let line = line.ok()?;
        let Some((name, value)) = line.split_once(": ") else {
            break;
        };
        headers.insert(name.to_lowercase(), value.to_owned());
    }
    let reply = handler(Request {
        path,
        authorization: headers.remove("authorization"),
        range: headers.remove("range"),
        user_agent: headers.remove("user-agent"),
    });
    let mut head = format!(
        "HTTP/1.1 {} X\r\nConnection: close\r\nContent-Length: {}\r\n",
        reply.status,
        reply.body.len()
    );
    for (name, value) in reply.headers {
        head += &format!("{name}: {value}\r\n");
    }
    stream.write_all((head + "\r\n").as_bytes()).ok()?;
    let sent = reply.cut.unwrap_or(reply.body.len());
    stream.write_all(&reply.body[..sent]).ok()?;
    if let Some(time) = reply.stall {
        std::thread::sleep(time);
        stream.write_all(&reply.body[sent..]).ok()?;
    }
    Some(())
}

impl Fake {
    pub fn start() -> Self {
        let state = Arc::new(Mutex::new(State::default()));
        let shared = state.clone();
        let storage = serve(move |request| {
            let mut state = shared.lock().unwrap();
            let reply = storage(&mut state, &request);
            state.storage.push(request);
            reply
        });
        let (shared, target) = (state.clone(), storage.clone());
        let address = serve(move |request| {
            let mut state = shared.lock().unwrap();
            let reply = registry(&mut state, &request, &target);
            state.registry.push(request);
            reply
        });
        // The realm of the token challenge needs the address.
        state
            .lock()
            .unwrap()
            .blobs
            .insert("address".into(), address.clone().into());
        Fake {
            address,
            storage,
            state,
        }
    }

    pub fn builder(&self) -> ClientBuilder {
        Client::builder()
            .plain_http(&self.address)
            .timeout(Duration::from_secs(10))
            .retry_delay(Duration::from_millis(1))
    }

    pub fn client(&self) -> Client {
        self.builder().build().unwrap()
    }

    pub fn name(&self, rest: &str) -> ImageRef {
        format!("{}/{rest}", self.address).parse().unwrap()
    }

    pub fn add_blob(&self, content: &[u8]) -> Descriptor {
        let digest = Digest::of(content);
        let mut state = self.state.lock().unwrap();
        state.blobs.insert(digest.to_string(), content.to_vec());
        Descriptor::new("application/octet-stream", digest, content.len() as u64)
    }

    pub fn add_manifest(&self, reference: Option<&str>, json: &serde_json::Value) -> Digest {
        let body = json.to_string().into_bytes();
        let digest = Digest::of(&body);
        let mut state = self.state.lock().unwrap();
        for key in [Some(digest.to_string()), reference.map(Into::into)] {
            state.manifests.extend(key.map(|key| (key, body.clone())));
        }
        digest
    }

    /// Adds an image and returns its entry for an image index.
    pub fn add_image(&self, tag: Option<&str>, version: &str, layers: &[&[u8]]) -> Descriptor {
        let platform = json!({"os": "windows", "architecture": "amd64", "os.version": version});
        let mut config = platform.clone();
        config["rootfs"] = json!({
            "type": "layers",
            "diff_ids": layers.iter().map(|l| Digest::of(&[b"tar of ", *l].concat())).collect::<Vec<_>>(),
        });
        let config = self.add_blob(config.to_string().as_bytes());
        let layers: Vec<_> = layers.iter().map(|l| self.add_blob(l)).collect();
        let manifest = json!({
            "schemaVersion": 2, "mediaType": media_type::DOCKER_MANIFEST,
            "config": config, "layers": layers,
        });
        let digest = self.add_manifest(tag, &manifest);
        let size = manifest.to_string().len() as u64;
        let mut entry = Descriptor::new(media_type::DOCKER_MANIFEST, digest, size);
        entry.platform = serde_json::from_value(platform).unwrap();
        entry
    }
}

fn registry(state: &mut State, request: &Request, storage: &str) -> Reply {
    if state.fail_first.0 > 0 {
        state.fail_first.0 -= 1;
        return error(state.fail_first.1);
    }
    let path = request.path.split('?').next().unwrap();
    if let Some(next) = state
        .next_page
        .as_ref()
        .filter(|_| path.ends_with("/a/tags/list"))
    {
        let mut reply = reply(200, r#"{"name":"a","tags":["1"]}"#);
        reply
            .headers
            .push(("Link", format!("<{next}>; rel=\"next\"")));
        return reply;
    }
    for (end, (status, body)) in &state.answers {
        if path.ends_with(end) {
            return reply(*status, body.clone());
        }
    }
    let address = String::from_utf8(state.blobs["address"].clone()).unwrap();
    if request.path.starts_with("/token") {
        return if state.login.is_none() || state.login == request.authorization {
            let token = state.token.clone().unwrap_or_default();
            reply(200, json!({"token": token}).to_string())
        } else {
            error(401)
        };
    }
    if let Some(token) = &state.token {
        if request.authorization.as_ref() != Some(&format!("Bearer {token}")) {
            let mut reply = error(401);
            let realm = state.realm.clone();
            let realm = realm.unwrap_or_else(|| format!("http://{address}/token"));
            let challenge = format!(r#"Bearer realm="{realm}",service="fake""#);
            reply.headers.push(("WWW-Authenticate", challenge));
            return reply;
        }
    }
    if path == "/v2/_catalog" {
        return reply(200, r#"{"repositories":["a","b/c"]}"#);
    }
    if path.ends_with("/tags/list") {
        if request.path.contains("last=") {
            return reply(200, r#"{"name":"a","tags":["3"]}"#);
        }
        let mut reply = reply(200, r#"{"name":"a","tags":["1","2"]}"#);
        let next = format!("<{path}?last=2>; rel=\"next\"");
        reply.headers.push(("Link", next));
        return reply;
    }
    if let Some((_, reference)) = path.split_once("/manifests/") {
        return match state.manifests.get(reference) {
            Some(body) => reply(200, body.clone()),
            None => error(404),
        };
    }
    match path.split_once("/blobs/") {
        Some((_, digest)) if state.blobs.contains_key(digest) => {
            let mut reply = reply(307, "");
            let location = format!("http://{storage}/{digest}?signature=1");
            reply.headers.push(("Location", location));
            reply
        }
        _ => error(404),
    }
}

fn storage(state: &mut State, request: &Request) -> Reply {
    let digest = request.path[1..].split('?').next().unwrap();
    let Some(body) = state.blobs.get(digest) else {
        return error(404);
    };
    let start = request.range.as_ref();
    let start = start.map(|r| {
        r["bytes=".len()..]
            .trim_end_matches('-')
            .parse::<usize>()
            .unwrap()
    });
    let start = match (start, state.range) {
        (Some(_), Range::Mislabeled) => return reply(206, body.clone()),
        (Some(_), Range::Refused(status)) => return error(status),
        (Some(_), Range::Ignored) => None,
        (start, _) => start,
    };
    let mut reply = match start {
        None => reply(200, body.clone()),
        Some(start) if start < body.len() => reply(206, &body[start..]),
        Some(_) => error(416),
    };
    if let Some(start) = start {
        let range = format!("bytes {start}-{}/{}", body.len() - 1, body.len());
        reply.headers.push(("Content-Range", range));
    }
    if state.cut_downloads > 0 {
        state.cut_downloads -= 1;
        reply.cut = Some(reply.body.len() / 2);
    }
    if let Some((stalled, time)) = &state.stall {
        if digest == stalled.to_string() {
            reply.cut = Some(reply.body.len() / 2);
            reply.stall = Some(*time);
        }
    }
    reply
}
