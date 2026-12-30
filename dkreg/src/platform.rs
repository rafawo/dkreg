// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

use std::fmt;

use crate::{Descriptor, DescriptorPlatform, Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Build {
    Exact(u32),
    UpTo(u32),
}

/// The platform an image has to run on.
///
/// Windows images are tied to a Windows build, such as 20348 for Windows Server
/// 2022 or 26100 for Windows Server 2025. A process-isolated container
/// generally needs an image of the host's own build. Hyper-V isolation also
/// runs images older than the host.
///
/// ```
/// use dkreg::Platform;
///
/// let server_2025 = Platform::windows_amd64().build(26100);
/// assert_eq!(server_2025.to_string(), "windows/amd64 build 26100");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Platform {
    os: String,
    architecture: String,
    variant: Option<String>,
    build: Option<Build>,
}

impl Platform {
    /// A platform by its OCI names, such as `linux` and `arm64`.
    pub fn new(os: &str, architecture: &str) -> Self {
        Self {
            os: os.to_owned(),
            architecture: architecture.to_owned(),
            variant: None,
            build: None,
        }
    }

    /// Windows on 64-bit x86, of any build.
    pub fn windows_amd64() -> Self {
        Self::new("windows", "amd64")
    }

    /// Linux on 64-bit x86.
    pub fn linux_amd64() -> Self {
        Self::new("linux", "amd64")
    }

    /// The platform this program runs on. On Windows it accepts images up to
    /// the host's build, and prefers the newest.
    pub fn host() -> Self {
        let os = match std::env::consts::OS {
            "macos" => "darwin",
            os => os,
        };
        let architecture = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "x86" => "386",
            "aarch64" => "arm64",
            "powerpc64" if cfg!(target_endian = "little") => "ppc64le",
            arch => arch,
        };
        let platform = Self::new(os, architecture);
        #[cfg(windows)]
        let platform = platform.up_to_build(windows_version::OsVersion::current().build);
        platform
    }

    /// Requires an architecture variant, such as `v7` for `arm`.
    pub fn variant(mut self, variant: &str) -> Self {
        self.variant = Some(variant.to_owned());
        self
    }

    /// Requires exactly this Windows build, at its newest revision.
    pub fn build(mut self, build: u32) -> Self {
        self.build = Some(Build::Exact(build));
        self
    }

    /// Accepts this Windows build or an older one, and prefers the newest.
    pub fn up_to_build(mut self, build: u32) -> Self {
        self.build = Some(Build::UpTo(build));
        self
    }

    /// Whether an image for `platform` satisfies this one.
    pub fn matches(&self, platform: &DescriptorPlatform) -> bool {
        // An arm64 image without a variant is v8, and the reverse.
        let variant = |v: &Option<String>| match (self.architecture.as_str(), v.as_deref()) {
            ("arm64", None) => Some("v8".to_owned()),
            (_, v) => v.map(str::to_owned),
        };
        platform.os == self.os
            && platform.architecture == self.architecture
            && (self.variant.is_none() || variant(&self.variant) == variant(&platform.variant))
            && match self.build {
                None => true,
                Some(wanted) => match (windows_build(platform), wanted) {
                    (Some((build, _)), Build::Exact(wanted)) => build == wanted,
                    (Some((build, _)), Build::UpTo(newest)) => build <= newest,
                    (None, _) => false,
                },
            }
    }

    /// Picks the best entry of an image index: the newest Windows version that
    /// matches, or the first match on other systems.
    pub fn select<'a>(&self, entries: &'a [Descriptor]) -> Result<&'a Descriptor> {
        let mut best: Option<(&Descriptor, (u32, u32))> = None;
        for entry in entries {
            let Some(platform) = &entry.platform else {
                continue;
            };
            let version = windows_build(platform).unwrap_or_default();
            if self.matches(platform) && best.is_none_or(|(_, newest)| version > newest) {
                best = Some((entry, version));
            }
        }
        best.map(|(entry, _)| entry).ok_or_else(|| {
            // "unknown" entries are attestations, not images.
            let platforms = entries.iter().filter_map(|e| e.platform.as_ref());
            self.no_match(platforms.filter(|p| p.os != "unknown"))
        })
    }

    pub(crate) fn no_match<'a>(
        &self,
        available: impl IntoIterator<Item = &'a DescriptorPlatform>,
    ) -> Error {
        Error::NoMatchingPlatform {
            wanted: self.to_string(),
            available: available.into_iter().map(|p| p.to_string()).collect(),
        }
    }
}

impl Default for Platform {
    fn default() -> Self {
        Self::host()
    }
}

/// The build and revision in a Windows version such as `10.0.26100.34034`.
fn windows_build(platform: &DescriptorPlatform) -> Option<(u32, u32)> {
    if platform.os != "windows" {
        return None;
    }
    let mut parts = platform.os_version.as_deref()?.split('.').skip(2);
    let build = parts.next()?.parse().ok()?;
    let revision = parts.next().and_then(|r| r.parse().ok()).unwrap_or(0);
    Some((build, revision))
}

impl fmt::Display for Platform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.os, self.architecture)?;
        if let Some(variant) = &self.variant {
            write!(f, "/{variant}")?;
        }
        match self.build {
            Some(Build::Exact(build)) => write!(f, " build {build}"),
            Some(Build::UpTo(build)) => write!(f, " up to build {build}"),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Digest;

    fn entry(os: &str, arch: &str, variant: Option<&str>, version: Option<&str>) -> Descriptor {
        let mut entry = Descriptor::new("m", Digest::of(b""), 0);
        entry.platform = Some(DescriptorPlatform {
            os: os.into(),
            architecture: arch.into(),
            variant: variant.map(Into::into),
            os_version: version.map(Into::into),
            os_features: Vec::new(),
        });
        entry
    }

    fn picked(platform: Platform, entries: &[Descriptor]) -> Option<String> {
        let picked = platform.select(entries).ok()?;
        Some(picked.platform.as_ref().unwrap().to_string())
    }

    #[test]
    fn windows_builds() {
        let entries = [
            entry("linux", "amd64", None, None),
            entry("windows", "amd64", None, Some("10.0.20348.2402")),
            entry("windows", "amd64", None, Some("10.0.26100.9")),
            entry("windows", "amd64", None, Some("10.0.26100.34034")),
            entry("windows", "arm64", None, Some("10.0.26100.34035")),
        ];
        let windows = Platform::windows_amd64;
        let newest = Some("windows/amd64 10.0.26100.34034".to_owned());
        let server_2022 = Some("windows/amd64 10.0.20348.2402".to_owned());
        assert_eq!(picked(windows(), &entries), newest);
        assert_eq!(picked(windows().build(26100), &entries), newest);
        assert_eq!(picked(windows().build(20348), &entries), server_2022);
        assert_eq!(picked(windows().build(22631), &entries), None);
        assert_eq!(picked(windows().up_to_build(22631), &entries), server_2022);
        assert_eq!(picked(windows().up_to_build(17763), &entries), None);
    }

    #[test]
    fn variants() {
        let entries = [
            entry("linux", "arm", Some("v6"), None),
            entry("linux", "arm", Some("v7"), None),
            entry("linux", "arm64", Some("v8"), None),
        ];
        let v7 = Platform::new("linux", "arm").variant("v7");
        assert_eq!(picked(v7, &entries).unwrap(), "linux/arm/v7");
        assert!(picked(Platform::new("linux", "arm64"), &entries).is_some());
        assert!(picked(Platform::new("linux", "arm64").variant("v8"), &entries).is_some());
    }

    #[test]
    fn no_match_lists_what_there_is() {
        let entries = [
            entry("linux", "amd64", None, None),
            entry("unknown", "unknown", None, None),
        ];
        let error = Platform::windows_amd64().select(&entries).unwrap_err();
        assert_eq!(
            error.to_string(),
            "the image is not available for windows/amd64; it has: linux/amd64"
        );
    }
}
