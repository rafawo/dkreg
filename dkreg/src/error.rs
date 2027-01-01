// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

use crate::{Digest, ImagePlatform, Platform};

/// The result of every fallible dkreg call.
pub type Result<T> = std::result::Result<T, Error>;

type Source = Box<dyn std::error::Error + Send + Sync>;

/// Everything that can go wrong in dkreg.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The text is not a valid image or registry name.
    #[non_exhaustive]
    InvalidReference {
        /// The text that was rejected.
        input: String,
        /// Why it was rejected.
        reason: &'static str,
    },
    /// The text is not a supported digest.
    InvalidDigest(String),
    /// The registry does not have the image, tag or blob.
    NotFound(String),
    /// The layer is not in the store: it was skipped or deleted.
    LayerNotStored(Digest),
    /// The registry or its token service refused access. Some registries also
    /// answer this way for a repository that does not exist.
    #[non_exhaustive]
    AccessDenied {
        /// What was asked for.
        what: String,
        /// The registry's explanation, which can be empty.
        message: String,
    },
    /// The registry sends clients to a token service on another host, which
    /// would receive the credentials. See `ClientBuilder::token_service`.
    #[non_exhaustive]
    UntrustedTokenService {
        /// The registry.
        registry: String,
        /// The address of the token service.
        service: String,
    },
    /// The registry is limiting how many requests it accepts.
    #[non_exhaustive]
    RateLimited {
        /// What was asked for.
        what: String,
        /// The registry's explanation, which can be empty.
        message: String,
    },
    /// The image exists, but not for the requested platform.
    #[non_exhaustive]
    NoMatchingPlatform {
        /// The platform that was asked for.
        wanted: Platform,
        /// The platforms the image has.
        available: Vec<ImagePlatform>,
    },
    /// The content does not match its digest.
    #[non_exhaustive]
    DigestMismatch {
        /// The digest the content should have.
        expected: Digest,
        /// The digest it has.
        actual: Digest,
    },
    /// A manifest, image config or store is malformed or of an unsupported kind.
    InvalidManifest(String),
    /// The registry's answer makes no sense, such as a web page instead of a
    /// list of tags.
    InvalidResponse(String),
    /// The registry answered with another error.
    #[non_exhaustive]
    Registry {
        /// The HTTP status code.
        status: u16,
        /// What the registry said.
        message: String,
    },
    /// The registry could not be reached, or the connection broke.
    Network(Source),
    /// The flag that was given to `Pull::cancel_on` was set.
    Cancelled,
    /// A local input or output error.
    Io(std::io::Error),
}

impl Error {
    /// Whether trying the same request again later can succeed.
    pub fn is_transient(&self) -> bool {
        match self {
            Error::Network(_) | Error::RateLimited { .. } => true,
            Error::Registry { status, .. } => *status >= 500 || *status == 408,
            _ => false,
        }
    }
}

/// Text from a registry, cut short and without control characters, which could
/// change what a terminal shows.
struct Foreign<'a>(&'a str);

impl std::fmt::Display for Foreign<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use std::fmt::Write;
        for (count, c) in self.0.trim().chars().enumerate() {
            match c {
                _ if count == 500 => return f.write_str("..."),
                c if c.is_control() => f.write_char(' ')?,
                c => f.write_char(c)?,
            }
        }
        Ok(())
    }
}

/// An error with its causes, which often hold the useful part.
fn causes(f: &mut std::fmt::Formatter<'_>, error: &dyn std::error::Error) -> std::fmt::Result {
    let mut text = error.to_string();
    write!(f, "{}", Foreign(&text))?;
    let mut next = error.source();
    while let Some(error) = next {
        // Some errors repeat their cause in their own text.
        let cause = error.to_string();
        if !text.contains(&cause) {
            write!(f, ": {}", Foreign(&cause))?;
            text = cause;
        }
        next = error.source();
    }
    Ok(())
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let explained = |f: &mut std::fmt::Formatter<'_>, message: &str| {
            if message.trim().is_empty() {
                return Ok(());
            }
            write!(f, ": {}", Foreign(message))
        };
        match self {
            Error::InvalidReference { input, reason } => {
                write!(f, "invalid name {input:?}: {reason}")
            }
            Error::InvalidDigest(text) => write!(f, "invalid or unsupported digest {text:?}"),
            Error::NotFound(what) => write!(f, "not found: {what}"),
            Error::LayerNotStored(digest) => write!(f, "layer {digest} is not in the store"),
            Error::AccessDenied { what, message } => {
                write!(f, "access denied to {what}")?;
                explained(f, message)
            }
            Error::UntrustedTokenService { registry, service } => write!(
                f,
                "{registry} sends its credentials to {}, which has to be allowed first",
                Foreign(service)
            ),
            Error::RateLimited { what, message } => {
                write!(f, "rate limited by the registry for {what}")?;
                explained(f, message)
            }
            Error::NoMatchingPlatform { wanted, available } => {
                write!(f, "the image is not available for {wanted}; it ")?;
                for (index, platform) in available.iter().enumerate() {
                    let before = if index == 0 { "has: " } else { ", " };
                    write!(f, "{before}{}", Foreign(&platform.to_string()))?;
                }
                if available.is_empty() {
                    f.write_str("names no platforms")?;
                }
                Ok(())
            }
            Error::DigestMismatch { expected, actual } => {
                write!(f, "content has digest {actual}, expected {expected}")
            }
            Error::InvalidManifest(why) => write!(f, "invalid manifest: {}", Foreign(why)),
            Error::InvalidResponse(why) => {
                write!(f, "unexpected answer from the registry: {}", Foreign(why))
            }
            Error::Registry { status, message } => {
                write!(f, "the registry answered with HTTP {status}")?;
                explained(f, message)
            }
            Error::Network(source) => {
                f.write_str("network error: ")?;
                causes(f, source.as_ref())
            }
            Error::Cancelled => f.write_str("cancelled"),
            Error::Io(source) => source.fmt(f),
        }
    }
}

/// The message of [`Error::Network`] and [`Error::Io`] includes the error they
/// hold, so `source` is what caused that one.
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(source) => source.source(),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_from_a_registry_is_made_safe() {
        let message = format!("\u{1b}[2J\nsorry {}", "x".repeat(1000));
        let error = Error::Registry {
            status: 500,
            message,
        };
        let text = error.to_string();
        assert!(text.contains("[2J sorry xxx") && text.len() < 600, "{text}");
        assert!(!text.contains(|c: char| c.is_control()));
    }

    #[test]
    fn what_can_be_tried_again() {
        let status = |status| Error::Registry {
            status,
            message: String::new(),
        };
        for (error, expected) in [
            (status(500), true),
            (status(408), true),
            (status(400), false),
            (Error::Network("x".into()), true),
            (Error::Cancelled, false),
            (Error::NotFound(String::new()), false),
        ] {
            assert_eq!(error.is_transient(), expected, "{error}");
        }
    }
}
