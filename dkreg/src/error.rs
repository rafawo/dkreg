// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

use crate::Digest;

/// The result of every fallible dkreg call.
pub type Result<T> = std::result::Result<T, Error>;

type Source = Box<dyn std::error::Error + Send + Sync>;

/// Everything that can go wrong in dkreg.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The text is not a valid image name.
    InvalidReference {
        /// The text that was parsed.
        input: String,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// The text is not a supported digest.
    InvalidDigest(String),
    /// The registry does not have the image, tag or blob.
    NotFound(String),
    /// The registry or its token service refused access. Some registries also
    /// answer this way for a repository that does not exist.
    AccessDenied(String),
    /// The registry is limiting how many requests it accepts.
    RateLimited(String),
    /// The image exists, but not for the requested platform.
    NoMatchingPlatform {
        /// The platform that was asked for.
        wanted: String,
        /// The platforms the image has.
        available: Vec<String>,
    },
    /// The content does not match its digest.
    DigestMismatch {
        /// The digest the content should have.
        expected: Digest,
        /// The digest it has.
        actual: Digest,
    },
    /// A manifest or image config is malformed or of an unsupported kind.
    InvalidManifest(String),
    /// The registry answered with another error.
    Registry {
        /// The HTTP status code.
        status: u16,
        /// What the registry said.
        message: String,
    },
    /// The registry could not be reached, or the connection broke.
    Network(Source),
    /// A local input or output error.
    Io(std::io::Error),
}

impl Error {
    /// Whether trying the same request again later can succeed.
    pub fn is_transient(&self) -> bool {
        match self {
            Error::Network(_) | Error::RateLimited(_) => true,
            Error::Registry { status, .. } => *status >= 500 || *status == 408,
            _ => false,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::InvalidReference { input, reason } => {
                write!(f, "invalid image name {input:?}: {reason}")
            }
            Error::InvalidDigest(text) => write!(f, "invalid or unsupported digest {text:?}"),
            Error::NotFound(what) => write!(f, "not found: {what}"),
            Error::AccessDenied(what) => write!(f, "access denied: {what}"),
            Error::RateLimited(what) => write!(f, "rate limited by the registry: {what}"),
            Error::NoMatchingPlatform { wanted, available } => write!(
                f,
                "the image is not available for {wanted}; it has: {}",
                available.join(", ")
            ),
            Error::DigestMismatch { expected, actual } => {
                write!(f, "content has digest {actual}, expected {expected}")
            }
            Error::InvalidManifest(why) => write!(f, "invalid manifest: {why}"),
            Error::Registry { status, message } => {
                write!(f, "the registry answered with HTTP {status}: {message}")
            }
            Error::Network(source) => write!(f, "network error: {source}"),
            Error::Io(source) => source.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Network(source) => Some(source.as_ref()),
            Error::Io(source) => Some(source),
            _ => None,
        }
    }
}

/// Gives back the dkreg error that a `BlobReader` wrapped, if there is one.
impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        error.downcast::<Error>().unwrap_or_else(Error::Io)
    }
}

impl From<Error> for std::io::Error {
    fn from(error: Error) -> Self {
        match error {
            Error::Io(error) => error,
            error => std::io::Error::other(error),
        }
    }
}
