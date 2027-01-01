// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Blocking client for container registries, with first-class support for
//! Windows images.
//!
//! dkreg downloads images into a folder in which every layer exists only once,
//! picks the right Windows version, and checks every byte against the digests
//! in the manifest. It works with Docker Hub, the Microsoft Container Registry
//! and any other registry that follows the OCI distribution specification.
//!
//! ```no_run
//! # #[cfg(feature = "oci-client")]
//! # fn main() -> dkreg::Result<()> {
//! use dkreg::{Client, ImageStore, Platform};
//!
//! let store = ImageStore::open_default()?;
//! let name = "mcr.microsoft.com/windows/nanoserver:ltsc2025".parse()?;
//! let image = Client::new()?
//!     .pull(&name)
//!     .platform(Platform::windows_amd64().build(26100))
//!     .to(&store)?;
//!
//! for layer in image.layers() { // base layer first
//!     let mut tar_gz = layer.open()?;
//!     std::io::copy(&mut tar_gz, &mut std::io::sink())?;
//! }
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "oci-client"))]
//! # fn main() {}
//! ```
//!
//! To read an image without storing it, use `Client::resolve` and
//! `Client::open_blob`.
//!
//! # Features
//!
//! - `oci-client` (default): the `Client`. Without it, dkreg has no network code,
//!   and can only read and clean up images that are in an [`ImageStore`].
//!   It needs one of the other two.
//! - `native-tls` (default): TLS from the operating system. It is used if both
//!   are on.
//! - `rustls`: TLS from rustls, for systems without OpenSSL. Use it with
//!   `default-features = false`.
//!
//! The API blocks the calling thread. The client runs its network code on a
//! thread of its own.

// Without TLS, tokens for an https registry would go to a proxy in the clear.
#[cfg(all(
    feature = "oci-client",
    not(any(feature = "native-tls", feature = "rustls"))
))]
compile_error!("the `oci-client` feature needs `native-tls` or `rustls`");

mod digest;
mod error;
mod manifest;
mod platform;
mod reference;
mod store;

#[cfg(feature = "oci-client")]
mod backend;
#[cfg(feature = "oci-client")]
mod client;
#[cfg(feature = "oci-client")]
mod pull;

pub use digest::{Digest, Hasher};
pub use error::{Error, Result};
pub use manifest::{
    Descriptor, Image, ImageConfig, ImageIndex, ImageManifest, ImagePlatform, Layer, Manifest,
    RootFs, media_type,
};
pub use platform::Platform;
pub use reference::ImageRef;
pub use store::{ImageStore, Pruned, RemovedImage, StoredImage, StoredLayer};

#[cfg(feature = "oci-client")]
pub use client::{BlobReader, Client, ClientBuilder, Credentials, FetchedManifest};
#[cfg(feature = "oci-client")]
pub use pull::{LayerProgress, Pull};
