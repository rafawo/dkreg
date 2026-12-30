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
    sync::Arc,
    time::Duration,
};

use crate::{
    Descriptor, Digest, Error, Hasher, Image, ImageConfig, ImageRef, ImageStore, Manifest,
    Platform, Result,
    backend::{Backend, Chunks, Config, OciBackend},
    pull::download,
    reference::{canonical_registry, is_registry},
};

/// Manifests and configs are small; anything larger is refused.
const MAX_CONFIG_SIZE: u64 = 8 * 1024 * 1024;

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

#[derive(Clone, Copy)]
struct Retry {
    attempts: u32,
    delay: Duration,
}

impl Retry {
    /// Waits before the next attempt, or gives the error back if there is none.
    fn wait(&self, failures: u32, error: Error) -> Result<()> {
        if failures > self.attempts || !error.is_transient() {
            return Err(error);
        }
        std::thread::sleep(self.delay * 2u32.saturating_pow(failures - 1).min(32));
        Ok(())
    }

    fn run<T>(&self, mut request: impl FnMut() -> Result<T>) -> Result<T> {
        let mut failures = 0;
        loop {
            match request() {
                Ok(value) => return Ok(value),
                Err(error) => {
                    failures += 1;
                    self.wait(failures, error)?;
                }
            }
        }
    }
}

/// Settings for a [`Client`].
#[derive(Clone, Debug)]
pub struct ClientBuilder {
    credentials: HashMap<String, Credentials>,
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
            .insert(canonical_registry(registry).to_owned(), credentials);
        self
    }

    /// Uses unencrypted HTTP for `registry`, for example `localhost:5000`.
    pub fn plain_http(mut self, registry: &str) -> Self {
        self.plain_http.push(registry.to_owned());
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
    pub fn build(self) -> Result<Client> {
        let backend = OciBackend::new(Config {
            credentials: self.credentials,
            plain_http: self.plain_http,
            timeout: self.timeout,
        })?;
        Ok(Client {
            backend: Arc::new(backend),
            retry: Retry {
                attempts: self.retries,
                delay: self.retry_delay,
            },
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

/// A client for any number of registries. Clones share their connections.
#[derive(Clone)]
pub struct Client {
    backend: Arc<dyn Backend>,
    retry: Retry,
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
            plain_http: Vec::new(),
            timeout: Duration::from_secs(60),
            retries: 5,
            retry_delay: Duration::from_millis(500),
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
    /// that is in `store` is taken from there, and the config is added to it.
    pub(crate) fn resolve_with(
        &self,
        name: &ImageRef,
        platform: &Platform,
        store: Option<&ImageStore>,
    ) -> Result<(Vec<u8>, Image)> {
        let mut fetched = self.manifest(name)?;
        let mut index_digest = None;
        if let Manifest::Index(index) = &fetched.manifest {
            let digest = platform.select(&index.manifests)?.digest;
            index_digest = Some(fetched.digest);
            let stored = match store {
                Some(store) => store.read_small(&digest)?,
                None => None,
            };
            fetched = match stored {
                Some(raw) => FetchedManifest {
                    manifest: Manifest::parse(&raw)?,
                    digest,
                    raw,
                },
                None => self.manifest(&name.with_digest(digest))?,
            };
        }
        let Manifest::Image(manifest) = fetched.manifest else {
            return Err(Error::InvalidManifest(
                "an image index points to another index".into(),
            ));
        };
        let config = self.config(name, &manifest.config, store)?;
        if index_digest.is_none() && !platform.matches(&config.platform) {
            return Err(platform.no_match([&config.platform]));
        }
        let image = Image::new(fetched.digest, index_digest, manifest, config)?;
        Ok((fetched.raw, image))
    }

    fn config(
        &self,
        name: &ImageRef,
        blob: &Descriptor,
        store: Option<&ImageStore>,
    ) -> Result<ImageConfig> {
        if blob.size > MAX_CONFIG_SIZE {
            return Err(Error::InvalidManifest(
                "the image config is too large".into(),
            ));
        }
        if let Some(store) = store {
            download(self, name, blob, store, &|_| true)?;
            // Read it from the registry below if the stored copy is damaged.
            if let Some(config) = store.read_small(&blob.digest)? {
                return ImageConfig::parse(&config);
            }
        }
        let mut config = Vec::new();
        self.open_blob(name, blob)?.read_to_end(&mut config)?;
        ImageConfig::parse(&config)
    }

    /// Reads a manifest without picking a platform.
    pub fn manifest(&self, name: &ImageRef) -> Result<FetchedManifest> {
        let raw = self.retry.run(|| self.backend.manifest(name))?;
        let digest = Digest::of(&raw);
        if let Some(expected) = name.digest().filter(|expected| **expected != digest) {
            return Err(Error::DigestMismatch {
                expected: *expected,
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

    /// Lists every tag of the repository in `name`.
    pub fn tags(&self, name: &ImageRef) -> Result<Vec<String>> {
        self.retry.run(|| self.backend.tags(name))
    }

    /// Lists every repository of a registry, if the registry allows it.
    pub fn catalog(&self, registry: &str) -> Result<Vec<String>> {
        if !is_registry(registry) {
            return Err(Error::InvalidReference {
                input: registry.to_owned(),
                reason: "the registry is not a valid host name",
            });
        }
        self.retry
            .run(|| self.backend.catalog(canonical_registry(registry)))
    }
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client").finish_non_exhaustive()
    }
}

/// Reads a blob and checks its size and digest.
///
/// A broken connection is resumed where it stopped. The last read fails with
/// [`Error::DigestMismatch`] if the content is wrong, so only trust the content
/// once a read has returned `Ok(0)`. `Error::from` turns the `std::io::Error` of
/// a failed read back into the dkreg error.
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

    /// Puts the next piece in the buffer, or checks the digest at the end.
    fn fill(&mut self) -> Result<()> {
        while self.received < self.blob.size {
            match self.next_chunk() {
                Ok(chunk) => {
                    self.failures = 0;
                    self.received += chunk.len() as u64;
                    if self.received > self.blob.size {
                        return Err(Error::InvalidManifest(format!(
                            "{} is larger than the {} bytes in the manifest",
                            self.blob.digest, self.blob.size
                        )));
                    }
                    if let Some(hasher) = &mut self.hasher {
                        hasher.update(&chunk);
                    }
                    self.buffer = chunk;
                    self.consumed = 0;
                    return Ok(());
                }
                Err(error) => {
                    self.chunks = None;
                    self.failures += 1;
                    self.client.retry.wait(self.failures, error)?;
                }
            }
        }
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
