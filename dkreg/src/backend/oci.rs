// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex, RwLock, mpsc::RecvTimeoutError},
    time::Duration,
};

use futures_util::{Stream, StreamExt, TryStreamExt};
use http::{StatusCode, header};
use http_body_util::{LengthLimitError, Limited};
use oci_client::{
    Client, Reference,
    client::{BlobResponse, ClientConfig, ClientProtocol, LayerDescriptor},
    errors::{DigestError, OciDistributionError, OciEnvelope},
    secrets::RegistryAuth,
    transport::{Body, BoxError, EffectiveUrl, NoRedirect, Request, Response},
};
use tokio::runtime::{Builder, Runtime};

use super::{Backend, Chunks, Config};
use crate::{
    Credentials, Descriptor, Error, ImageRef, Result, client::Stop, media_type,
    reference::canonical_registry,
};

const USER_AGENT: &str = concat!("dkreg/", env!("CARGO_PKG_VERSION"));

/// Hand data to the reader in pieces of at least this size, to limit how often
/// two threads have to wake each other up.
const CHUNK: usize = 256 * 1024;

/// The most to keep in memory of anything but a blob. Registries limit manifests
/// to 4 MB or so, but some have a page of tags that is over 10 MB.
const MAX_METADATA: usize = 32 * 1024 * 1024;

/// A runtime on one background thread. Calls send it a task and wait for the
/// answer, which also works when the caller is itself inside async code.
struct Worker(Option<Runtime>);

impl Worker {
    fn run<T: Send + 'static>(
        &self,
        stop: &Stop,
        task: impl Future<Output = Result<T>> + Send + 'static,
    ) -> Result<T> {
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let runtime = self.0.as_ref().expect("only Drop takes the runtime");
        let task = runtime.spawn(async move {
            let _ = sender.send(task.await);
        });
        loop {
            match receiver.recv_timeout(Duration::from_millis(100)) {
                Ok(result) => return result,
                Err(RecvTimeoutError::Timeout) => {
                    if let Err(cancelled) = stop.check() {
                        task.abort();
                        return Err(cancelled);
                    }
                }
                Err(RecvTimeoutError::Disconnected) => {
                    return Err(Error::Network("the request was aborted".into()));
                }
            }
        }
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        // A plain drop waits for the thread, which panics inside async code.
        if let Some(runtime) = self.0.take() {
            runtime.shutdown_background();
        }
    }
}

/// Sends the requests of oci-client.
///
/// Its own transport has no limit on the size of answers. It also changes with
/// the reqwest features that other crates in the program turn on, such as
/// decompression, which breaks digests, and HTTP/2, where one slow layer can
/// hold up the others.
#[derive(Clone)]
struct Http {
    /// Follows redirects.
    normal: reqwest::Client,
    /// For token requests, which carry a password.
    direct: reqwest::Client,
    /// For registries on this computer, which a proxy can't reach.
    local: reqwest::Client,
    /// Where registries, by host and port, said that their token service is.
    token_services: Arc<Mutex<HashMap<String, String>>>,
}

impl Http {
    fn new(timeout: Duration) -> Result<Self> {
        let builder = || {
            reqwest::Client::builder()
                .user_agent(USER_AGENT)
                .http1_only()
                .no_gzip()
                .no_brotli()
                .no_deflate()
                .no_zstd()
                .connect_timeout(timeout.min(Duration::from_secs(30)))
                .read_timeout(timeout)
        };
        let build =
            |builder: reqwest::ClientBuilder| builder.build().map_err(|e| Error::Network(e.into()));
        Ok(Self {
            normal: build(builder())?,
            direct: build(builder().redirect(reqwest::redirect::Policy::none()))?,
            local: build(builder().no_proxy())?,
            token_services: Arc::default(),
        })
    }

    fn client(&self, host: Option<&str>) -> &reqwest::Client {
        let host = host.unwrap_or_default().trim_matches(['[', ']']);
        let address = host.parse::<std::net::IpAddr>();
        if host == "localhost" || address.is_ok_and(|address| address.is_loopback()) {
            &self.local
        } else {
            &self.normal
        }
    }

    async fn send(self, request: Request) -> std::result::Result<Response, BoxError> {
        let token = request.extensions().get::<NoRedirect>().is_some();
        let path = request.uri().path();
        let small = token || !path.contains("/blobs/");
        let authority = request.uri().authority().map(|a| a.to_string());
        let client = match request.uri().host() {
            _ if token => &self.direct,
            host => self.client(host),
        };
        let response = client.execute(reqwest::Request::try_from(request)?).await?;
        let url: http::Uri = response.url().as_str().parse()?;
        if let Some(realm) = realm(&response) {
            let mut services = self
                .token_services
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            services.insert(authority.unwrap_or_default(), realm);
        }
        let small = small || !response.status().is_success();
        let mut response = http::Response::from(response).map(|body| {
            if small {
                Body::wrap(Limited::new(body, MAX_METADATA))
            } else {
                Body::wrap(body)
            }
        });
        response.extensions_mut().insert(EffectiveUrl(url));
        Ok(response)
    }
}

/// The address of the token service in a 401 answer.
fn realm(response: &reqwest::Response) -> Option<String> {
    if response.status() != StatusCode::UNAUTHORIZED {
        return None;
    }
    let challenge = response.headers().get(header::WWW_AUTHENTICATE)?;
    let challenge = challenge.to_str().ok()?;
    let start = challenge.to_ascii_lowercase().find("realm=\"")? + "realm=\"".len();
    challenge[start..].split('"').next().map(Into::into)
}

/// The scheme, host and port of an https URL.
fn https_origin(url: &str) -> Option<reqwest::Url> {
    let mut url = reqwest::Url::parse(url).ok()?;
    let plain = url.username().is_empty() && url.password().is_none();
    if url.scheme() != "https" || !plain {
        return None;
    }
    url.set_path("/");
    url.set_query(None);
    url.set_fragment(None);
    Some(url)
}

pub(crate) struct OciBackend {
    http: Http,
    /// Replaced when an anonymous request finds another token service.
    client: RwLock<Client>,
    trusted: Mutex<HashMap<String, Vec<reqwest::Url>>>,
    config: Config,
    worker: Arc<Worker>,
}

impl OciBackend {
    pub fn new(config: Config) -> Result<Self> {
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("dkreg")
            .enable_all()
            .build()?;
        let mut trusted: HashMap<_, Vec<_>> = HashMap::new();
        for (registry, services) in &config.token_services {
            for service in services {
                let origin = https_origin(service).ok_or_else(|| Error::InvalidReference {
                    input: service.clone(),
                    reason: "a token service needs an https:// address",
                })?;
                trusted
                    .entry(protocol_name(registry))
                    .or_default()
                    .push(origin);
            }
        }
        let http = Http::new(config.timeout)?;
        let client = client(&http, &config, &trusted);
        Ok(Self {
            http,
            client: RwLock::new(client),
            trusted: Mutex::new(trusted),
            config,
            worker: Arc::new(Worker(Some(runtime))),
        })
    }

    fn auth(&self, registry: &str) -> RegistryAuth {
        match self.config.credentials.get(registry) {
            None => RegistryAuth::Anonymous,
            Some(Credentials::Basic { user, password }) => {
                RegistryAuth::Basic(user.clone(), password.clone())
            }
            Some(Credentials::Token(token)) => RegistryAuth::Bearer(token.clone()),
        }
    }

    /// Runs a request, and once more if it found a new token service that it
    /// may use.
    fn run<T, F>(
        &self,
        registry: &str,
        what: &str,
        stop: &Stop,
        request: impl Fn(Client, RegistryAuth) -> F,
    ) -> Result<T>
    where
        T: Send + 'static,
        F: Future<Output = OciResult<T>> + Send + 'static,
    {
        loop {
            let client = self.client.read().unwrap_or_else(|e| e.into_inner());
            let task = request(client.clone(), self.auth(registry));
            drop(client);
            let (what, http) = (what.to_owned(), self.http.clone());
            let result = self.worker.run(stop, async move {
                task.await.map_err(|error| convert(error, &what, &http))
            });
            match result {
                Err(Error::UntrustedTokenService { registry, service })
                    if self.may_learn(&registry) && self.learn(&registry, &service) => {}
                result => return result,
            }
        }
    }

    /// Anonymous requests have no secrets that a token service could steal.
    fn may_learn(&self, registry: &str) -> bool {
        let credentials = &self.config.credentials;
        !credentials.contains_key(&canonical_registry(registry))
    }

    /// Allows a token service, and tells whether that makes a difference.
    fn learn(&self, registry: &str, service: &str) -> bool {
        let Some(origin) = https_origin(service) else {
            return false;
        };
        let mut trusted = self.trusted.lock().unwrap_or_else(|e| e.into_inner());
        let origins = trusted.entry(protocol_name(registry)).or_default();
        if origins.contains(&origin) {
            // Another thread was faster, or oci-client has another objection.
            return false;
        }
        origins.push(origin);
        let client = client(&self.http, &self.config, &trusted);
        *self.client.write().unwrap_or_else(|e| e.into_inner()) = client;
        true
    }
}

fn client(http: &Http, config: &Config, trusted: &HashMap<String, Vec<reqwest::Url>>) -> Client {
    let client_config = ClientConfig {
        protocol: ClientProtocol::HttpsExcept(config.plain_http.clone()),
        trusted_token_origins: trusted.clone(),
        max_listing_pages: 1000,
        ..Default::default()
    };
    let http = http.clone();
    let transport = tower::service_fn(move |request| http.clone().send(request));
    Client::new_with_transport(client_config, transport)
}

/// The name that oci-client has for a registry.
fn protocol_name(registry: &str) -> String {
    let reference = Reference::with_tag(registry.to_owned(), "a".into(), "a".into());
    reference.resolve_registry().to_owned()
}

fn reference(image: &ImageRef) -> Reference {
    let (registry, repository) = (image.registry().to_owned(), image.repository().to_owned());
    match (image.digest(), image.tag()) {
        (Some(digest), _) => Reference::with_digest(registry, repository, digest.to_string()),
        (None, tag) => Reference::with_tag(registry, repository, tag.unwrap_or("latest").into()),
    }
}

type OciResult<T> = std::result::Result<T, OciDistributionError>;

type ByteStream = std::pin::Pin<Box<dyn Stream<Item = Result<Vec<u8>>> + Send>>;

/// The content of a blob, and how much of it comes before the offset.
type Download = (ByteStream, u64);

/// Downloads from the registry, which can redirect to its storage.
async fn from_registry(
    client: Client,
    auth: RegistryAuth,
    image: Reference,
    digest: String,
    offset: u64,
    size: u64,
) -> OciResult<Download> {
    client
        .store_auth_if_needed(image.resolve_registry(), &auth)
        .await;
    let layer = LayerDescriptor {
        digest: &digest,
        urls: &None,
    };
    let full = || async {
        let stream = client.pull_blob_stream(&image, &layer).await?;
        Ok(BlobResponse::Full(stream))
    };
    let response = if offset == 0 {
        full().await
    } else {
        let partial = client.pull_blob_stream_partial(&image, &layer, offset, None);
        match partial.await {
            // The server can't continue a download.
            Err(
                OciDistributionError::ServerError { code, .. }
                | OciDistributionError::RegistryError { code, .. },
            ) if matches!(code, 400 | 416 | 501) => full().await,
            response => response,
        }
    };
    let (stream, skip) = match response? {
        // Some servers say that they send a part, and send everything.
        BlobResponse::Partial(stream) if stream.content_length == Some(size) => (stream, offset),
        BlobResponse::Partial(stream) => (stream, 0),
        // The server ignored the offset.
        BlobResponse::Full(stream) => (stream, offset),
    };
    let stream = stream.map(|piece| match piece {
        Ok(bytes) => Ok(bytes.to_vec()),
        // oci-client checks the digest as well.
        Err(error) => Err(match error.downcast::<DigestError>() {
            Ok(error) => mismatch(error),
            Err(error) => Error::Network(error.into()),
        }),
    });
    Ok((Box::pin(stream), skip))
}

/// Downloads from another URL in the manifest. It gets no credentials, because
/// anyone can write a manifest.
async fn from_url(http: Http, url: String, offset: u64, size: u64) -> Result<Download> {
    let failed = |e: reqwest::Error| Error::Network(e.without_url().into());
    let bad = |_| Error::InvalidResponse("the manifest has an invalid URL".into());
    let url = reqwest::Url::parse(&url).map_err(bad)?;
    let mut request = http.client(url.host_str()).get(url);
    if offset > 0 {
        request = request.header(header::RANGE, format!("bytes={offset}-"));
    }
    let response = request.send().await.map_err(failed)?;
    let skip = match response.status() {
        StatusCode::PARTIAL_CONTENT if response.content_length() != Some(size) => 0,
        status if status.is_success() => offset,
        status => {
            return Err(Error::Registry {
                status: status.as_u16(),
                message: "the download from another URL of the manifest failed".into(),
            });
        }
    };
    let stream = response.bytes_stream().map_ok(|bytes| bytes.to_vec());
    Ok((Box::pin(stream.map_err(failed)), skip))
}

impl Backend for OciBackend {
    fn manifest(&self, image: &ImageRef, stop: &Stop) -> Result<Vec<u8>> {
        let reference = reference(image);
        // Each read has a timeout, but they can be many.
        let limit = self.config.timeout * 5;
        let request = move |client: Client, auth| {
            let reference = reference.clone();
            async move {
                let accept = [
                    media_type::OCI_INDEX,
                    media_type::DOCKER_INDEX,
                    media_type::OCI_MANIFEST,
                    media_type::DOCKER_MANIFEST,
                ];
                let pull = client.pull_manifest_raw(&reference, &auth, &accept);
                match tokio::time::timeout(limit, pull).await {
                    Ok(result) => Ok(result?.0.to_vec()),
                    Err(_) => Err(OciDistributionError::IoError(
                        std::io::ErrorKind::TimedOut.into(),
                    )),
                }
            }
        };
        self.run(image.registry(), &image.to_string(), stop, request)
    }

    fn blob(
        &self,
        image: &ImageRef,
        blob: &Descriptor,
        offset: u64,
        stop: &Stop,
    ) -> Result<Box<dyn Chunks>> {
        let (digest, size) = (blob.digest.to_string(), blob.size);
        let name = format!("{}/{}@{digest}", image.registry(), image.repository());
        let reference = reference(image);
        let request = move |client, auth| {
            from_registry(
                client,
                auth,
                reference.clone(),
                digest.clone(),
                offset,
                size,
            )
        };
        let mut result = self.run(image.registry(), &name, stop, request);
        for url in &blob.urls {
            if matches!(result, Ok(_) | Err(Error::Cancelled)) {
                break;
            }
            if !url.starts_with("https://") && !url.starts_with("http://") {
                continue;
            }
            let download = from_url(self.http.clone(), url.clone(), offset, size);
            match self.worker.run(stop, download) {
                // What the registry says is more useful, unless it is final and
                // trying this URL again can help.
                Err(error) if !error.is_transient() => {}
                other => result = other,
            }
        }
        let (stream, skip) = result?;
        Ok(Box::new(OciChunks {
            stream: Some(stream),
            skip,
            failed: None,
            worker: self.worker.clone(),
            stop: stop.clone(),
        }))
    }

    fn tags(&self, image: &ImageRef, stop: &Stop) -> Result<Vec<String>> {
        let reference = reference(image);
        let name = format!("{}/{}", image.registry(), image.repository());
        let request = move |client: Client, auth| {
            let reference = reference.clone();
            async move { Ok(client.list_tags(&reference, &auth, None, None).await?.tags) }
        };
        self.run(image.registry(), &name, stop, request)
    }

    fn catalog(&self, registry: &str, stop: &Stop) -> Result<Vec<String>> {
        let reference = Reference::with_tag(registry.into(), "catalog".into(), "latest".into());
        let request = move |client: Client, auth| {
            let reference = reference.clone();
            async move {
                let catalog = client.catalog(&reference, &auth, None, None).await?;
                Ok(catalog.repositories)
            }
        };
        self.run(registry, registry, stop, request)
    }
}

struct OciChunks {
    stream: Option<ByteStream>,
    skip: u64,
    failed: Option<Error>,
    worker: Arc<Worker>,
    stop: Stop,
}

impl Chunks for OciChunks {
    fn next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        loop {
            if let Some(error) = self.failed.take() {
                return Err(error);
            }
            let Some(mut stream) = self.stream.take() else {
                return Ok(None);
            };
            let (stream, mut data, failed) = self.worker.run(&self.stop, async move {
                let mut data = Vec::new();
                while data.len() < CHUNK {
                    match stream.next().await {
                        Some(Ok(bytes)) => data.extend_from_slice(&bytes),
                        Some(Err(error)) => return Ok((None, data, Some(error))),
                        None => return Ok((None, data, None)),
                    }
                }
                Ok((Some(stream), data, None))
            })?;
            self.stream = stream;
            // Hand out what arrived before the error first.
            self.failed = failed;
            let skipped = self.skip.min(data.len() as u64);
            self.skip -= skipped;
            data.drain(..skipped as usize);
            if !data.is_empty() {
                return Ok(Some(data));
            }
        }
    }
}

/// Whether no connection could be made at all.
pub(crate) fn unreachable(error: &Error) -> bool {
    let Error::Network(source) = error else {
        return false;
    };
    let error = source.downcast_ref::<reqwest::Error>();
    error.is_some_and(|e| e.is_connect() && !e.is_timeout())
}

fn mismatch(error: DigestError) -> Error {
    if let DigestError::VerificationError { expected, actual } = &error {
        if let (Ok(expected), Ok(actual)) = (expected.parse(), actual.parse()) {
            return Error::DigestMismatch { expected, actual };
        }
    }
    Error::InvalidResponse(error.to_string())
}

/// The registry's own words in an error answer.
fn explanation(envelope: OciEnvelope) -> String {
    let messages = envelope.errors.into_iter().map(|error| error.message);
    messages.collect::<Vec<_>>().join("; ")
}

fn convert(error: OciDistributionError, what: &str, http: &Http) -> Error {
    use OciDistributionError as E;
    let what = || what.to_owned();
    let by_status = |status: u16, message: String| match status {
        404 => Error::NotFound(what()),
        401 | 403 => Error::AccessDenied {
            what: what(),
            message,
        },
        429 => Error::RateLimited {
            what: what(),
            message,
        },
        _ => Error::Registry { status, message },
    };
    match error {
        E::RegistryError { code, envelope, .. } => by_status(code, explanation(envelope)),
        E::ServerError { code, message, .. } => by_status(code, message),
        E::AuthenticationFailure { status, reason } => {
            let message = match serde_json::from_str(&reason) {
                Ok(envelope) => explanation(envelope),
                Err(_) => reason,
            };
            match status {
                // It is the token service that is missing, not the image.
                404 => Error::Registry {
                    status,
                    message: format!("no token service: {message}"),
                },
                _ => by_status(status, message),
            }
        }
        E::UnauthorizedError { .. } => by_status(401, String::new()),
        E::ImageManifestNotFoundError(_) => by_status(404, String::new()),
        E::UntrustedTokenRealm { registry } => {
            let services = http
                .token_services
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let service = services.get(&registry).cloned().unwrap_or_default();
            let registry = canonical_registry(&registry);
            Error::UntrustedTokenService { registry, service }
        }
        E::DigestError(error) => mismatch(error),
        E::IoError(error) => Error::Network(error.into()),
        E::RequestError(error) => request_error(error),
        E::TransportError(error) => match error.downcast::<reqwest::Error>() {
            Ok(error) => request_error(*error),
            Err(error) if error.is::<LengthLimitError>() => {
                Error::InvalidResponse(format!("{} is too large", what()))
            }
            Err(error) => Error::Network(error),
        },
        error => Error::InvalidResponse(format!("{}: {error}", what())),
    }
}

fn request_error(error: reqwest::Error) -> Error {
    // Trying these again gives the same result.
    if error.is_builder() || error.is_redirect() {
        return Error::InvalidResponse(error.without_url().to_string());
    }
    Error::Network(error.into())
}
