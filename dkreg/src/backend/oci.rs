// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

use std::{future::Future, sync::Arc, time::Duration};

use futures_util::StreamExt;
use oci_client::{
    Client, Reference,
    client::{BlobResponse, ClientConfig, ClientProtocol, LayerDescriptor, SizedStream},
    errors::{DigestError, OciDistributionError},
    secrets::RegistryAuth,
};
use tokio::runtime::{Builder, Runtime};

use super::{Backend, Chunks, Config};
use crate::{Credentials, Descriptor, Error, ImageRef, Result, media_type};

const USER_AGENT: &str = concat!("dkreg/", env!("CARGO_PKG_VERSION"));

/// Hand data to the reader in pieces of at least this size, to limit how often
/// two threads have to wake each other up.
const CHUNK: usize = 256 * 1024;

/// A runtime on one background thread. Calls send it a task and wait for the
/// answer, which also works when the caller is itself inside async code.
struct Worker(Option<Runtime>);

impl Worker {
    fn run<T: Send + 'static>(
        &self,
        task: impl Future<Output = Result<T>> + Send + 'static,
    ) -> Result<T> {
        let (sender, receiver) = std::sync::mpsc::sync_channel(1);
        let runtime = self.0.as_ref().expect("only Drop takes the runtime");
        runtime.spawn(async move {
            let _ = sender.send(task.await);
        });
        receiver
            .recv()
            .unwrap_or_else(|_| Err(Error::Network("the request was aborted".into())))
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

pub(crate) struct OciBackend {
    client: Client,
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
        let client_config = ClientConfig {
            protocol: ClientProtocol::HttpsExcept(config.plain_http.clone()),
            connect_timeout: Some(config.timeout.min(Duration::from_secs(30))),
            read_timeout: Some(config.timeout),
            max_listing_pages: 1000,
            user_agent: USER_AGENT,
            ..Default::default()
        };
        // `Client::new` falls back to default settings if these are not valid.
        let client = Client::try_from(client_config).map_err(|e| convert(e, "the client"))?;
        Ok(Self {
            client,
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
}

fn reference(image: &ImageRef) -> Reference {
    let (registry, repository) = (image.registry().to_owned(), image.repository().to_owned());
    match (image.digest(), image.tag()) {
        (Some(digest), _) => Reference::with_digest(registry, repository, digest.to_string()),
        (None, tag) => Reference::with_tag(registry, repository, tag.unwrap_or("latest").into()),
    }
}

impl Backend for OciBackend {
    fn manifest(&self, image: &ImageRef) -> Result<Vec<u8>> {
        let (client, auth) = (self.client.clone(), self.auth(image.registry()));
        let (reference, name) = (reference(image), image.to_string());
        self.worker.run(async move {
            let accept = [
                media_type::OCI_INDEX,
                media_type::DOCKER_INDEX,
                media_type::OCI_MANIFEST,
                media_type::DOCKER_MANIFEST,
            ];
            let (body, _) = client
                .pull_manifest_raw(&reference, &auth, &accept)
                .await
                .map_err(|e| convert(e, &name))?;
            Ok(body.to_vec())
        })
    }

    fn blob(&self, image: &ImageRef, blob: &Descriptor, offset: u64) -> Result<Box<dyn Chunks>> {
        let (client, auth) = (self.client.clone(), self.auth(image.registry()));
        let (reference, digest) = (reference(image), blob.digest.to_string());
        let urls = (!blob.urls.is_empty()).then(|| blob.urls.clone());
        let name = format!("{}/{}@{digest}", image.registry(), image.repository());
        let (stream, skip) = self.worker.run(async move {
            client
                .store_auth_if_needed(reference.resolve_registry(), &auth)
                .await;
            let layer = LayerDescriptor {
                digest: &digest,
                urls: &urls,
            };
            let response = if offset == 0 {
                client
                    .pull_blob_stream(&reference, &layer)
                    .await
                    .map(BlobResponse::Full)
            } else {
                client
                    .pull_blob_stream_partial(&reference, &layer, offset, None)
                    .await
            };
            Ok(match response.map_err(|e| convert(e, &name))? {
                BlobResponse::Partial(stream) => (stream, 0),
                // The server ignored the offset and sent everything.
                BlobResponse::Full(stream) => (stream, offset),
            })
        })?;
        Ok(Box::new(OciChunks {
            stream: Some(stream),
            skip,
            failed: None,
            worker: self.worker.clone(),
        }))
    }

    fn tags(&self, image: &ImageRef) -> Result<Vec<String>> {
        let (client, auth) = (self.client.clone(), self.auth(image.registry()));
        let (reference, name) = (reference(image), image.to_string());
        self.worker.run(async move {
            let tags = client.list_tags(&reference, &auth, None, None).await;
            Ok(tags.map_err(|e| convert(e, &name))?.tags)
        })
    }

    fn catalog(&self, registry: &str) -> Result<Vec<String>> {
        let (client, auth) = (self.client.clone(), self.auth(registry));
        let name = registry.to_owned();
        let reference = Reference::with_tag(name.clone(), "catalog".into(), "latest".into());
        self.worker.run(async move {
            let catalog = client.catalog(&reference, &auth, None, None).await;
            Ok(catalog.map_err(|e| convert(e, &name))?.repositories)
        })
    }
}

struct OciChunks {
    stream: Option<SizedStream>,
    skip: u64,
    failed: Option<Error>,
    worker: Arc<Worker>,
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
            let (stream, mut data, failed) = self.worker.run(async move {
                let mut data = Vec::new();
                while data.len() < CHUNK {
                    match stream.next().await {
                        Some(Ok(bytes)) => data.extend_from_slice(&bytes),
                        Some(Err(error)) => {
                            return Ok((None, data, Some(Error::Network(error.into()))));
                        }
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

fn convert(error: OciDistributionError, what: &str) -> Error {
    use OciDistributionError as E;
    let by_status = |status: u16, message: String| match status {
        404 => Error::NotFound(what.to_owned()),
        401 | 403 => Error::AccessDenied(what.to_owned()),
        429 => Error::RateLimited(what.to_owned()),
        _ => Error::Registry { status, message },
    };
    match error {
        E::RegistryError { code, envelope, .. } => by_status(code, envelope.to_string()),
        E::ServerError { code, message, .. } => by_status(code, message),
        E::AuthenticationFailure { status, reason } => by_status(status, reason),
        E::UnauthorizedError { .. } => Error::AccessDenied(what.to_owned()),
        E::ImageManifestNotFoundError(_) => Error::NotFound(what.to_owned()),
        E::DigestError(DigestError::VerificationError { expected, actual }) => {
            match (expected.parse(), actual.parse()) {
                (Ok(expected), Ok(actual)) => Error::DigestMismatch { expected, actual },
                _ => Error::InvalidDigest(expected),
            }
        }
        E::IoError(error) => Error::Network(error.into()),
        E::RequestError(error) => Error::Network(error.into()),
        E::TransportError(error) => Error::Network(error),
        error => Error::InvalidManifest(format!("{what}: {error}")),
    }
}
