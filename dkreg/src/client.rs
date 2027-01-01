// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

use std::{
    collections::HashMap,
    fmt,
    io::{Read, Write},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use crate::{
    Descriptor, Digest, Error, Hasher, Image, ImageConfig, ImageRef, Manifest, Platform, Result,
    backend::{Backend, Chunks, Config, OciBackend, unreachable},
    pull::download,
    reference::{canonical_registry, is_registry, is_repository, is_tag},
    store::Lease,
};

/// Configs are small; anything larger is refused. The backend limits manifests.
const MAX_CONFIG_SIZE: u64 = 8 * 1024 * 1024;

/// Larger times overflow somewhere below.
const MAX_TIME: Duration = Duration::from_secs(24 * 60 * 60);

/// How to sign in to a registry.
#[derive(Clone)]
#[non_exhaustive]
pub enum Credentials {
    /// A user name and a password or access token. If the registry uses a token
    /// service, as Docker Hub does, they are exchanged for a token there.
    Basic {
        /// The user name.
        user: String,
        /// The password or access token.
        password: String,
    },
    /// A bearer token, sent as it is.
    Token(String),
}

impl Credentials {
    /// A user name and a password or access token.
    pub fn basic(user: impl Into<String>, password: impl Into<String>) -> Self {
        Self::Basic {
            user: user.into(),
            password: password.into(),
        }
    }

    /// A bearer token.
    pub fn token(token: impl Into<String>) -> Self {
        Self::Token(token.into())
    }
}

/// Hides the secrets.
impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Basic { user, .. } => write!(f, "Basic({user:?}, ***)"),
            Self::Token(_) => f.write_str("Token(***)"),
        }
    }
}

/// Tells requests to give up. Clones share it.
#[derive(Clone, Default)]
pub(crate) struct Stop {
    failed: Arc<AtomicBool>,
    cancelled: Option<Arc<AtomicBool>>,
}

impl Stop {
    pub fn set(&self) {
        self.failed.store(true, Ordering::Relaxed);
    }

    pub fn is_set(&self) -> bool {
        let cancelled = self.cancelled.as_ref();
        self.failed.load(Ordering::Relaxed) || cancelled.is_some_and(|c| c.load(Ordering::Relaxed))
    }

    pub fn check(&self) -> Result<()> {
        if self.is_set() {
            return Err(Error::Cancelled);
        }
        Ok(())
    }

    pub fn sleep(&self, mut time: Duration) -> Result<()> {
        loop {
            self.check()?;
            if time.is_zero() {
                return Ok(());
            }
            let step = time.min(Duration::from_millis(100));
            std::thread::sleep(step);
            time -= step;
        }
    }
}

#[derive(Clone, Copy)]
struct Retry {
    attempts: u32,
    delay: Duration,
}

impl Retry {
    /// Waits before the next attempt, or gives the error back if there is none.
    fn wait(&self, failures: u32, error: Error, stop: &Stop) -> Result<()> {
        // A wrong name or a closed port is unlikely to change soon.
        let attempts = self
            .attempts
            .min(if unreachable(&error) { 2 } else { u32::MAX });
        if failures > attempts || !error.is_transient() {
            return Err(error);
        }
        let factor = 2u32.saturating_pow(failures - 1).min(32);
        stop.sleep(self.delay.saturating_mul(factor).min(MAX_TIME))
    }

    fn run<T>(&self, stop: &Stop, mut request: impl FnMut() -> Result<T>) -> Result<T> {
        let mut failures = 0;
        loop {
            match request() {
                Ok(value) => return Ok(value),
                Err(error) => {
                    failures += 1;
                    self.wait(failures, error, stop)?;
                }
            }
        }
    }
}

/// Settings for a [`Client`].
#[derive(Clone, Debug)]
pub struct ClientBuilder {
    credentials: HashMap<String, Credentials>,
    token_services: HashMap<String, Vec<String>>,
    plain_http: Vec<String>,
    timeout: Duration,
    retries: u32,
    retry_delay: Duration,
}

impl ClientBuilder {
    /// Signs in to `registry`, for example `docker.io`. The credentials are only
    /// sent to that registry and its token service.
    pub fn credentials(mut self, registry: &str, credentials: Credentials) -> Self {
        self.credentials
            .insert(canonical_registry(registry), credentials);
        self
    }

    /// Lets `registry` send its [`credentials`](Self::credentials) to a token
    /// service on another host, for example `https://gitlab.example.com` for
    /// `registry.example.com`. Otherwise requests with credentials fail with
    /// [`Error::UntrustedTokenService`], which names the service.
    ///
    /// The services of Docker Hub and GitLab.com are known, and anonymous
    /// requests, which have no secrets, can use any service.
    pub fn token_service(mut self, registry: &str, service: &str) -> Self {
        self.token_services
            .entry(canonical_registry(registry))
            .or_default()
            .push(service.to_owned());
        self
    }

    /// Uses unencrypted HTTP for `registry`, for example `localhost:5000`.
    pub fn plain_http(mut self, registry: &str) -> Self {
        self.plain_http.push(canonical_registry(registry));
        self
    }

    /// Gives up on a connection that sends nothing for this long. 60 seconds by
    /// default.
    pub fn timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// How many times to retry after a temporary failure. 5 by default. A
    /// download that made progress starts counting again.
    pub fn retries(mut self, retries: u32) -> Self {
        self.retries = retries;
        self
    }

    /// The wait before the first retry, which doubles each time. 500
    /// milliseconds by default.
    pub fn retry_delay(mut self, delay: Duration) -> Self {
        self.retry_delay = delay;
        self
    }

    /// Creates the client. It connects on the first request.
    ///
    /// Fails with [`Error::InvalidReference`] if the settings name something
    /// that can't be a registry, such as `https://docker.io`.
    pub fn build(self) -> Result<Client> {
        let registries = self.credentials.keys().chain(self.token_services.keys());
        for registry in registries.chain(&self.plain_http) {
            check_registry(registry)?;
        }
        let backend = OciBackend::new(Config {
            credentials: self.credentials,
            token_services: self.token_services,
            plain_http: self.plain_http,
            timeout: self.timeout.clamp(Duration::from_millis(1), MAX_TIME),
        })?;
        Ok(Client {
            backend: Arc::new(backend),
            retry: Retry {
                attempts: self.retries,
                delay: self.retry_delay,
            },
            stop: Stop::default(),
        })
    }
}

/// A manifest together with the exact bytes its digest covers.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct FetchedManifest {
    /// The digest of `raw`.
    pub digest: Digest,
    /// The manifest as the registry sent it.
    pub raw: Vec<u8>,
    /// The parsed manifest.
    pub manifest: Manifest,
}

fn check_registry(registry: &str) -> Result<()> {
    if is_registry(registry) {
        return Ok(());
    }
    Err(Error::InvalidReference {
        input: registry.to_owned(),
        reason: "the registry is not a valid host name",
    })
}

/// A client for any number of registries. Clones share their connections.
///
/// It uses the proxy of the system, or the one in the `HTTPS_PROXY`,
/// `HTTP_PROXY` and `NO_PROXY` environment variables, except for registries on
/// this computer.
#[derive(Clone)]
pub struct Client {
    backend: Arc<dyn Backend>,
    retry: Retry,
    pub(crate) stop: Stop,
}

impl Client {
    /// An anonymous client with the default settings.
    pub fn new() -> Result<Self> {
        Self::builder().build()
    }

    /// Starts from the default settings.
    pub fn builder() -> ClientBuilder {
        ClientBuilder {
            credentials: HashMap::new(),
            token_services: HashMap::from([(
                "registry.gitlab.com".to_owned(),
                vec!["https://gitlab.com".to_owned()],
            )]),
            plain_http: Vec::new(),
            timeout: Duration::from_secs(60),
            retries: 5,
            retry_delay: Duration::from_millis(500),
        }
    }

    /// A client whose requests give up when this one's caller wants them to.
    pub(crate) fn stoppable(&self, cancelled: Option<Arc<AtomicBool>>) -> Self {
        Self {
            stop: Stop {
                failed: Arc::default(),
                cancelled,
            },
            ..self.clone()
        }
    }

    /// Finds the image for `platform`: reads the manifest, follows an image
    /// index to the best match, and reads the config.
    ///
    /// The platform is also checked when the name leads straight to one image,
    /// as `windows/nanoserver:ltsc2025-arm64` does.
    pub fn resolve(&self, name: &ImageRef, platform: &Platform) -> Result<Image> {
        Ok(self.resolve_with(name, platform, None)?.1)
    }

    /// Resolves an image and also returns its manifest as it was sent. Content
    /// that is in the store is taken from there, and the config is added to it.
    pub(crate) fn resolve_with(
        &self,
        name: &ImageRef,
        platform: &Platform,
        store: Option<&Lease>,
    ) -> Result<(Vec<u8>, Image)> {
        let mut fetched = match name.digest() {
            Some(digest) => self.stored_manifest(name, digest, store)?,
            None => self.manifest(name)?,
        };
        let mut index_digest = None;
        let mut listed = None;
        if let Manifest::Index(index) = &fetched.manifest {
            let entry = platform.select(&index.manifests)?;
            index_digest = Some(fetched.digest);
            listed = entry.platform.clone();
            fetched = self.stored_manifest(name, entry.digest, store)?;
        }
        let Manifest::Image(manifest) = fetched.manifest else {
            return Err(Error::InvalidManifest(
                "an image index points to another index".into(),
            ));
        };
        let config = self.config(name, &manifest.config, store)?;
        let image = Image::new(fetched.digest, index_digest, listed, manifest, config)?;
        // The config can tell what the index left out.
        if !platform.matches(image.platform()) {
            return Err(platform.no_match([image.platform()]));
        }
        Ok((fetched.raw, image))
    }

    /// A manifest from the store, or from the registry if it isn't there.
    fn stored_manifest(
        &self,
        name: &ImageRef,
        digest: Digest,
        store: Option<&Lease>,
    ) -> Result<FetchedManifest> {
        if let Some(lease) = store {
            lease.hold([digest])?;
            if let Some(raw) = lease.store.read_small(&digest)? {
                return Ok(FetchedManifest {
                    manifest: Manifest::parse(&raw)?,
                    digest,
                    raw,
                });
            }
        }
        self.manifest(&name.with_digest(digest))
    }

    fn config(
        &self,
        name: &ImageRef,
        blob: &Descriptor,
        store: Option<&Lease>,
    ) -> Result<ImageConfig> {
        if blob.size > MAX_CONFIG_SIZE {
            return Err(Error::InvalidManifest(
                "the image config is too large".into(),
            ));
        }
        let Some(lease) = store else {
            let mut config = Vec::new();
            self.open_blob(name, blob)?.read_to_end(&mut config)?;
            return ImageConfig::parse(&config);
        };
        lease.hold([blob.digest])?;
        if lease.store.read_small(&blob.digest)?.is_none() {
            // A damaged one would count as stored.
            if lease.store.has(blob)? {
                lease.store.discard(&blob.digest)?;
            }
            download(self, name, blob, lease, &|_| ())?;
        }
        match lease.store.read_small(&blob.digest)? {
            Some(config) => ImageConfig::parse(&config),
            None => Err(Error::LayerNotStored(blob.digest)),
        }
    }

    /// Reads a manifest without picking a platform.
    pub fn manifest(&self, name: &ImageRef) -> Result<FetchedManifest> {
        let raw = self
            .retry
            .run(&self.stop, || self.backend.manifest(name, &self.stop))?;
        let digest = Digest::of(&raw);
        if let Some(expected) = name.digest().filter(|expected| *expected != digest) {
            return Err(Error::DigestMismatch {
                expected,
                actual: digest,
            });
        }
        Ok(FetchedManifest {
            manifest: Manifest::parse(&raw)?,
            digest,
            raw,
        })
    }

    /// Opens a layer or config of `name` for reading.
    ///
    /// The descriptor's other URLs are tried, without credentials, if the
    /// registry itself doesn't have the content.
    pub fn open_blob(&self, name: &ImageRef, blob: &Descriptor) -> Result<BlobReader> {
        self.open_blob_at(name, blob, 0, Hasher::new())
    }

    /// Continues after the first `received` bytes, which `hasher` has seen.
    pub(crate) fn open_blob_at(
        &self,
        name: &ImageRef,
        blob: &Descriptor,
        received: u64,
        hasher: Hasher,
    ) -> Result<BlobReader> {
        let mut reader = BlobReader {
            client: self.clone(),
            name: name.clone(),
            blob: blob.clone(),
            chunks: None,
            buffer: Vec::new(),
            consumed: 0,
            received,
            hasher: Some(hasher),
            wrong: None,
            failures: 0,
        };
        // Report a missing blob here instead of on the first read.
        reader.fill()?;
        Ok(reader)
    }

    /// Lists every tag of the repository in `name`. Text that can't be a tag is
    /// left out.
    pub fn tags(&self, name: &ImageRef) -> Result<Vec<String>> {
        let list = || self.backend.tags(name, &self.stop);
        let mut tags = self.retry.run(&self.stop, list)?;
        tags.retain(|tag| is_tag(tag));
        Ok(tags)
    }

    /// Lists every repository of a registry, if the registry allows it. Text
    /// that can't be a repository is left out.
    pub fn catalog(&self, registry: &str) -> Result<Vec<String>> {
        let registry = canonical_registry(registry);
        check_registry(&registry)?;
        let list = || self.backend.catalog(&registry, &self.stop);
        let mut repositories = self.retry.run(&self.stop, list)?;
        repositories.retain(|repository| is_repository(repository));
        Ok(repositories)
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

/// Reads a blob and checks its size and digest.
///
/// A broken connection is resumed where it stopped. Wrong content is noticed
/// before the last piece is handed out, and the read fails with
/// [`Error::DigestMismatch`]. So only trust the content once all of it has been
/// read; if you stop earlier, call [`finish`](Self::finish). `Error::from` turns
/// the `std::io::Error` of a failed read back into the dkreg error.
pub struct BlobReader {
    client: Client,
    name: ImageRef,
    blob: Descriptor,
    chunks: Option<Box<dyn Chunks>>,
    buffer: Vec<u8>,
    consumed: usize,
    received: u64,
    /// Taken once the content has been checked.
    hasher: Option<Hasher>,
    /// The digest of content that turned out to be wrong.
    wrong: Option<Digest>,
    failures: u32,
}

impl BlobReader {
    /// The size of the whole blob in bytes.
    pub fn size(&self) -> u64 {
        self.blob.size
    }

    /// Reads and checks what is left, for callers that don't need all of it.
    pub fn finish(mut self) -> Result<()> {
        while self.received < self.blob.size {
            self.fill()?;
        }
        self.check()
    }

    /// Puts the next piece in the buffer, unless the content is wrong.
    fn fill(&mut self) -> Result<()> {
        while self.received < self.blob.size {
            match self.next_chunk() {
                Ok(chunk) => {
                    self.failures = 0;
                    self.received += chunk.len() as u64;
                    if self.received > self.blob.size {
                        self.chunks = None;
                        return Err(Error::InvalidResponse(format!(
                            "{} is larger than the {} bytes in the manifest",
                            self.blob.digest, self.blob.size
                        )));
                    }
                    if let Some(hasher) = &mut self.hasher {
                        hasher.update(&chunk);
                    }
                    if self.received == self.blob.size {
                        self.check()?;
                    }
                    self.buffer = chunk;
                    self.consumed = 0;
                    return Ok(());
                }
                Err(error) => {
                    self.chunks = None;
                    self.failures += 1;
                    let client = &self.client;
                    client.retry.wait(self.failures, error, &client.stop)?;
                }
            }
        }
        self.check()
    }

    fn check(&mut self) -> Result<()> {
        self.chunks = None;
        if let Some(hasher) = self.hasher.take() {
            self.wrong = Some(hasher.finish()).filter(|actual| *actual != self.blob.digest);
        }
        // Keep failing if the caller reads on.
        match self.wrong {
            Some(actual) => Err(Error::DigestMismatch {
                expected: self.blob.digest,
                actual,
            }),
            None => Ok(()),
        }
    }

    fn next_chunk(&mut self) -> Result<Vec<u8>> {
        let chunks = match &mut self.chunks {
            Some(chunks) => chunks,
            None => self.chunks.insert(self.client.backend.blob(
                &self.name,
                &self.blob,
                self.received,
                &self.client.stop,
            )?),
        };
        chunks
            .next_chunk()?
            .ok_or_else(|| Error::Network("the connection closed too early".into()))
    }
}

impl Read for BlobReader {
    fn read(&mut self, mut buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.consumed == self.buffer.len() {
            self.buffer.clear();
            self.consumed = 0;
            self.fill()?;
        }
        let read = buf.write(&self.buffer[self.consumed..])?;
        self.consumed += read;
        Ok(read)
    }
}

impl fmt::Debug for BlobReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BlobReader")
            .field("name", &self.name)
            .field("digest", &self.blob.digest)
            .field("received", &self.received)
            .field("size", &self.blob.size)
            .finish_non_exhaustive()
    }
}
