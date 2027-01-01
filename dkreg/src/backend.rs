// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! The few registry operations the rest of the crate needs.
//!
//! Everything above this interface is independent of the HTTP client, so
//! another client can be added next to oci-client.

mod oci;

use std::{collections::HashMap, time::Duration};

use crate::{Credentials, Descriptor, ImageRef, Result, client::Stop};

pub(crate) use oci::{OciBackend, unreachable};

/// The registries in here are canonical names.
pub(crate) struct Config {
    pub credentials: HashMap<String, Credentials>,
    /// The origins that may get the credentials of a registry, next to itself.
    pub token_services: HashMap<String, Vec<String>>,
    pub plain_http: Vec<String>,
    pub timeout: Duration,
}

/// Every call gives up with `Cancelled` when `stop` is set.
pub(crate) trait Backend: Send + Sync {
    /// The manifest exactly as the registry sent it.
    fn manifest(&self, image: &ImageRef, stop: &Stop) -> Result<Vec<u8>>;

    /// A blob from byte `offset` on. The caller checks the digest.
    fn blob(
        &self,
        image: &ImageRef,
        blob: &Descriptor,
        offset: u64,
        stop: &Stop,
    ) -> Result<Box<dyn Chunks>>;

    fn tags(&self, image: &ImageRef, stop: &Stop) -> Result<Vec<String>>;

    fn catalog(&self, registry: &str, stop: &Stop) -> Result<Vec<String>>;
}

/// The body of a blob, piece by piece.
pub(crate) trait Chunks: Send {
    fn next_chunk(&mut self) -> Result<Option<Vec<u8>>>;
}
