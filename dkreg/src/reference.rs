// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

use std::{fmt, str::FromStr};

use crate::{Digest, Error};

const DOCKER_HUB: &str = "docker.io";

/// The name of an image: a registry, a repository, and a tag or digest.
///
/// Names follow the Docker rules. Without a registry they mean Docker Hub, and
/// without a tag or digest they mean the tag `latest`:
///
/// ```
/// use dkreg::ImageRef;
///
/// let nano: ImageRef = "mcr.microsoft.com/windows/nanoserver:ltsc2025".parse()?;
/// assert_eq!(nano.registry(), "mcr.microsoft.com");
/// assert_eq!(nano.repository(), "windows/nanoserver");
/// assert_eq!(nano.tag(), Some("ltsc2025"));
///
/// let ubuntu: ImageRef = "ubuntu".parse()?;
/// assert_eq!(ubuntu.to_string(), "docker.io/library/ubuntu:latest");
/// # Ok::<(), dkreg::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ImageRef {
    registry: String,
    repository: String,
    tag: Option<String>,
    digest: Option<Digest>,
}

impl ImageRef {
    /// The registry host, with its port if it has one.
    pub fn registry(&self) -> &str {
        &self.registry
    }

    /// The repository inside the registry.
    pub fn repository(&self) -> &str {
        &self.repository
    }

    /// The tag, if the name has one. When there is also a digest, the digest
    /// decides which image is meant.
    pub fn tag(&self) -> Option<&str> {
        self.tag.as_deref()
    }

    /// The digest, if the name has one.
    pub fn digest(&self) -> Option<Digest> {
        self.digest
    }

    /// Whether both names mean the same image: a tag next to a digest doesn't
    /// count.
    pub(crate) fn same_image(&self, other: &Self) -> bool {
        self.registry == other.registry
            && self.repository == other.repository
            && self.digest == other.digest
            && (self.digest.is_some() || self.tag == other.tag)
    }

    /// The same repository with another tag.
    pub fn with_tag(&self, tag: &str) -> Result<Self, Error> {
        if !is_tag(tag) {
            return Err(Error::InvalidReference {
                input: tag.to_owned(),
                reason: "the tag is not valid",
            });
        }
        Ok(Self {
            tag: Some(tag.to_owned()),
            digest: None,
            ..self.clone()
        })
    }

    /// The same repository, pinned to a digest.
    pub fn with_digest(&self, digest: Digest) -> Self {
        Self {
            tag: None,
            digest: Some(digest),
            ..self.clone()
        }
    }
}

/// Lowercase letters and digits, with single separators between them.
fn is_path_component(text: &str) -> bool {
    let alnum = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit();
    text.starts_with(alnum)
        && text.ends_with(alnum)
        && text
            .split(alnum)
            .all(|sep| matches!(sep, "" | "." | "_" | "__") || sep.bytes().all(|b| b == b'-'))
}

pub(crate) fn is_tag(text: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.len() <= 128 && text.starts_with(word) && text.chars().all(|c| word(c) || ".-".contains(c))
}

pub(crate) fn is_registry(text: &str) -> bool {
    let (host, port) = match text.strip_prefix('[').and_then(|t| t.split_once(']')) {
        Some((address, rest)) => {
            if address.parse::<std::net::Ipv6Addr>().is_err() {
                return false;
            }
            (
                "ipv6",
                rest.strip_prefix(':').or((!rest.is_empty()).then_some("")),
            )
        }
        None => match text.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (text, None),
        },
    };
    let label = |l: &str| {
        !l.is_empty()
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    };
    // URLs read hosts such as 127.1 and 0x7f.0.0.1 as other addresses.
    let last = host.rsplit('.').next().unwrap_or_default();
    let number = last.bytes().all(|b| b.is_ascii_digit()) || last.to_lowercase().starts_with("0x");
    host.split('.').all(label)
        && (!number || host.parse::<std::net::Ipv4Addr>().is_ok())
        && port.is_none_or(|p| p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u16>().is_ok())
}

/// One spelling for every registry: lowercase, and one name for Docker Hub.
pub(crate) fn canonical_registry(registry: &str) -> String {
    let registry = registry.to_ascii_lowercase();
    match registry.as_str() {
        "index.docker.io" | "registry-1.docker.io" => DOCKER_HUB.to_owned(),
        _ => registry,
    }
}

/// Registries can answer with any text, but only these can be names.
#[cfg_attr(not(feature = "oci-client"), allow(dead_code))]
pub(crate) fn is_repository(text: &str) -> bool {
    text.len() <= 255 && text.split('/').all(is_path_component)
}

impl FromStr for ImageRef {
    type Err = Error;

    fn from_str(input: &str) -> Result<Self, Error> {
        let invalid = |reason| Error::InvalidReference {
            input: input.to_owned(),
            reason,
        };
        if input.contains("://") {
            return Err(invalid("leave out the http:// or https:// prefix"));
        }
        let (name, digest) = match input.split_once('@') {
            Some((name, digest)) => (name, Some(digest.parse()?)),
            None => (input, None),
        };
        // A colon before the last slash belongs to the registry's port.
        let (name, tag) = match name.rsplit_once(':') {
            Some((name, tag)) if !tag.contains('/') => (name, Some(tag)),
            _ => (name, None),
        };
        // The first part is a registry only if it cannot be a repository.
        let (registry, repository) = match name.split_once('/') {
            Some((first, rest)) if first.contains(['.', ':']) || first == "localhost" => {
                (first, rest)
            }
            _ => (DOCKER_HUB, name),
        };
        if !is_registry(registry) {
            return Err(invalid("the registry is not a valid host name"));
        }
        let registry = canonical_registry(registry);
        if registry == DOCKER_HUB && name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(invalid("this is an image ID, not a name"));
        }
        let repository = if registry == DOCKER_HUB && !repository.contains('/') {
            format!("library/{repository}")
        } else {
            repository.to_owned()
        };
        if !is_repository(&repository) {
            return Err(invalid(
                "the repository needs lowercase letters, digits and single separators",
            ));
        }
        if tag.is_some_and(|tag| !is_tag(tag)) {
            return Err(invalid("the tag is not valid"));
        }
        let tag = match (tag, &digest) {
            (None, None) => Some("latest"),
            (tag, _) => tag,
        };
        Ok(ImageRef {
            registry,
            repository,
            tag: tag.map(str::to_owned),
            digest,
        })
    }
}

impl fmt::Display for ImageRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.registry, self.repository)?;
        if let Some(tag) = &self.tag {
            write!(f, ":{tag}")?;
        }
        if let Some(digest) = &self.digest {
            write!(f, "@{digest}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_names() {
        let hash = Digest::of(b"x");
        for (input, output) in [
            ("ubuntu", "docker.io/library/ubuntu:latest".to_owned()),
            ("rafawo/tool:1", "docker.io/rafawo/tool:1".to_owned()),
            (
                "index.docker.io/ubuntu",
                "docker.io/library/ubuntu:latest".to_owned(),
            ),
            ("localhost/a", "localhost/a:latest".to_owned()),
            (
                "registry-1.docker.io/a/b",
                "docker.io/a/b:latest".to_owned(),
            ),
            ("MyHost.local/app", "myhost.local/app:latest".to_owned()),
            ("10.0.0.1:5000/a", "10.0.0.1:5000/a:latest".to_owned()),
            (
                "localhost:5000/a/b:v1.0-x",
                "localhost:5000/a/b:v1.0-x".to_owned(),
            ),
            ("[::1]:5000/a", "[::1]:5000/a:latest".to_owned()),
            (
                "mcr.microsoft.com/windows:ltsc2019",
                "mcr.microsoft.com/windows:ltsc2019".to_owned(),
            ),
            (&format!("a.b/c@{hash}"), format!("a.b/c@{hash}")),
            (&format!("a.b/c:t@{hash}"), format!("a.b/c:t@{hash}")),
            ("a.b/c__d/e--f.g_h", "a.b/c__d/e--f.g_h:latest".to_owned()),
        ] {
            let parsed: ImageRef = input.parse().unwrap();
            assert_eq!(parsed.to_string(), output);
            assert_eq!(output.parse::<ImageRef>().unwrap(), parsed);
        }
    }

    #[test]
    fn with_tag_replaces_the_digest() {
        let name: ImageRef = "a.b/c".parse().unwrap();
        let pinned = name.with_digest(Digest::of(b"x"));
        assert_eq!(pinned.with_tag("2").unwrap().to_string(), "a.b/c:2");
        assert!(pinned.with_tag("no/tag").is_err());
        let tagged: ImageRef = format!("a.b/c:1@{}", Digest::of(b"x")).parse().unwrap();
        assert!(tagged.same_image(&pinned) && !tagged.same_image(&name));
    }

    #[test]
    fn bad_names() {
        for bad in [
            "",
            "https://mcr.microsoft.com/windows",
            "a.b/",
            "a.b//c",
            "a.b/../c",
            "a.b/Upper",
            "a.b/c:",
            "a.b/c:-x",
            "a.b/c d",
            "a.b/c?x=1",
            "a.b/c___d",
            "a.b/c@sha256:12",
            "a.b:port/c",
            "a.b:99999/c",
            "user@a.b/c",
            "[::1/c",
            "[::1]x/c",
            "-a.b/c",
            "2130706433:5000/a",
            "0x7f.1/a",
            "0177.0.0.1/a",
            "127.1/a",
            "192.168.1.256/a",
            &"a".repeat(64),
            &format!("a.b/{}", "a".repeat(256)),
            &format!("a.b/c:{}", "a".repeat(129)),
        ] {
            assert!(bad.parse::<ImageRef>().is_err(), "{bad:?}");
        }
    }
}
