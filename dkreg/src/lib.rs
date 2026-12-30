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
//! dkreg resolves an image name to the image for one platform, picks the right
//! Windows version, and reads its layers, checking every byte against the
//! digests in the manifest. It works with Docker Hub, the Microsoft Container
//! Registry and any other registry that follows the OCI distribution
//! specification.
//!
//! ```no_run
//! # #[cfg(feature = "oci-client")]
//! # fn main() -> dkreg::Result<()> {
//! use dkreg::{Client, ImageRef, Platform};
//!
//! let client = Client::new()?;
//! let name: ImageRef = "mcr.microsoft.com/windows/nanoserver:ltsc2025".parse()?;
//! let image = client.resolve(&name, &Platform::windows_amd64().build(26100))?;
//!
//! for layer in image.layers() { // base layer first
//!     let mut tar_gz = client.open_blob(&name, layer.descriptor())?;
//!     std::io::copy(&mut tar_gz, &mut std::io::sink())?;
//!     println!("{} is verified", layer.digest());
//! }
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "oci-client"))]
//! # fn main() {}
//! ```
//!
//! # Features
//!
//! - `oci-client` (default): the `Client`. Without it, only the image name,
//!   digest, platform and manifest types are built, with no network code.
//! - `native-tls` (default): TLS from the operating system.
//! - `rustls`: TLS from rustls, for systems without OpenSSL. Use it with
//!   `default-features = false`.
//!
//! The API blocks the calling thread. The client runs its network code on a
//! thread of its own.

mod digest;
mod error;
mod manifest;
mod platform;
mod reference;

#[cfg(feature = "oci-client")]
mod backend;
#[cfg(feature = "oci-client")]
mod client;

pub use digest::{Digest, Hasher};
pub use error::{Error, Result};
pub use manifest::{
    Descriptor, DescriptorPlatform, Image, ImageConfig, ImageIndex, ImageManifest, Layer, Manifest,
    RootFs, media_type,
};
pub use platform::Platform;
pub use reference::ImageRef;

#[cfg(feature = "oci-client")]
pub use client::{BlobReader, Client, ClientBuilder, Credentials, FetchedManifest};
