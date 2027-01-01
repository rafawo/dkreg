// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

use std::fmt;

use crate::{Descriptor, Error, ImagePlatform, Result, manifest::known_variant};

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

    /// The platform of the images this computer runs. On Windows it accepts
    /// images up to the host's build, and prefers the newest. On macOS it is
    /// Linux, which containers run there.
    pub fn host() -> Self {
        let os = match std::env::consts::OS {
            "macos" => "linux",
            os => os,
        };
        let architecture = match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "x86" => "386",
            "aarch64" => "arm64",
            "loongarch64" => "loong64",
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

    /// Whether an image for `platform` satisfies this one. Some Windows images
    /// don't say which build they are for; they satisfy every build.
    pub fn matches(&self, platform: &ImagePlatform) -> bool {
        let variant = known_variant(&self.architecture, self.variant.as_deref());
        platform.os == self.os
            && platform.architecture == self.architecture
            && (self.variant.is_none() || variant == platform.known_variant())
            && match (self.build, windows_build(platform)) {
                (None, _) | (_, None) => true,
                (Some(Build::Exact(wanted)), Some((build, _))) => build == wanted,
                (Some(Build::UpTo(newest)), Some((build, _))) => build <= newest,
            }
    }

    /// Picks the best entry of an image index: the newest Windows version that
    /// matches, then the usual variant of the architecture, and then the newest
    /// variant. Entries that are equally good count in their order.
    ///
    /// An index with a single entry may leave out its platform.
    pub fn select<'a>(&self, entries: &'a [Descriptor]) -> Result<&'a Descriptor> {
        let usual = known_variant(&self.architecture, None);
        let rank = |platform: &ImagePlatform| {
            let variant = self.variant.is_some() || platform.known_variant() == usual;
            let name = platform.known_variant().map(str::to_owned);
            (windows_build(platform), variant, name)
        };
        let mut best: Option<(&Descriptor, _)> = None;
        for entry in entries {
            let Some(platform) = entry.platform.as_ref().filter(|p| self.matches(p)) else {
                continue;
            };
            let rank = rank(platform);
            if best.as_ref().is_none_or(|(_, other)| rank > *other) {
                best = Some((entry, rank));
            }
        }
        if let Some((entry, _)) = best {
            return Ok(entry);
        }
        if let [entry] = entries {
            if entry.platform.is_none() {
                return Ok(entry);
            }
        }
        // "unknown" entries are attestations, not images.
        let platforms = entries.iter().filter_map(|e| e.platform.as_ref());
        Err(self.no_match(platforms.filter(|p| p.os != "unknown")))
    }

    pub(crate) fn no_match<'a>(
        &self,
        available: impl IntoIterator<Item = &'a ImagePlatform>,
    ) -> Error {
        Error::NoMatchingPlatform {
            wanted: self.clone(),
            available: available.into_iter().cloned().collect(),
        }
    }
}

impl Default for Platform {
    fn default() -> Self {
        Self::host()
    }
}

/// The build and revision in a Windows version such as `10.0.26100.34034`.
fn windows_build(platform: &ImagePlatform) -> Option<(u32, u32)> {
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
        entry.platform = Some(ImagePlatform {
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
    fn windows_images_without_a_version_are_the_last_choice() {
        let unknown = entry("windows", "amd64", None, None);
        let old = entry("windows", "amd64", None, Some("10.0.17763.1"));
        let new = entry("windows", "amd64", None, Some("10.0.26100.1"));
        let host = Platform::windows_amd64().up_to_build(20348);
        let only = std::slice::from_ref(&unknown);
        assert_eq!(picked(host.clone(), only).unwrap(), "windows/amd64");
        assert_eq!(
            picked(Platform::windows_amd64().build(1), only).unwrap(),
            "windows/amd64"
        );
        let entries = [unknown, old, new];
        assert_eq!(
            picked(host, &entries).unwrap(),
            "windows/amd64 10.0.17763.1"
        );
    }

    #[test]
    fn a_build_includes_itself() {
        let entries = [entry("windows", "amd64", None, Some("10.0.26100.1"))];
        let at = |build| picked(Platform::windows_amd64().up_to_build(build), &entries);
        assert!(at(26100).is_some() && at(26101).is_some() && at(26099).is_none());
    }

    #[test]
    fn takes_the_usual_variant_if_none_is_asked_for() {
        let entries = [
            entry("linux", "amd64", Some("v3"), None),
            entry("linux", "amd64", None, None),
            entry("linux", "amd64", None, None),
            entry("linux", "arm", Some("v5"), None),
            entry("linux", "arm", Some("v7"), None),
            entry("linux", "arm64", None, None),
        ];
        assert_eq!(
            picked(Platform::linux_amd64(), &entries).unwrap(),
            "linux/amd64"
        );
        let first = Platform::linux_amd64().select(&entries).unwrap();
        assert!(std::ptr::eq(first, &entries[1]), "the first of equals");
        let arm = |variant: Option<&str>| {
            let arm = Platform::new("linux", "arm");
            picked(variant.iter().fold(arm, |p, v| p.variant(v)), &entries)
        };
        assert_eq!(arm(None).unwrap(), "linux/arm/v7");
        assert_eq!(arm(Some("v5")).unwrap(), "linux/arm/v5");
        assert_eq!(arm(Some("v6")), None);
        // The order doesn't matter, or a store would pick another one.
        let (v5, v6) = (
            entry("linux", "arm", Some("v5"), None),
            entry("linux", "arm", Some("v6"), None),
        );
        for entries in [[v5.clone(), v6.clone()], [v6, v5]] {
            let any = picked(Platform::new("linux", "arm"), &entries);
            assert_eq!(any.unwrap(), "linux/arm/v6");
        }
        let v8 = Platform::new("linux", "arm64").variant("v8");
        assert!(picked(v8, &entries).is_some());
    }

    #[test]
    fn a_single_entry_needs_no_platform() {
        let entries = [(); 2].map(|()| Descriptor::new("m", Digest::of(b""), 0));
        let linux = Platform::linux_amd64();
        assert!(linux.select(&entries[..1]).is_ok());
        let error = linux.select(&entries).unwrap_err();
        assert!(
            error.to_string().ends_with("it names no platforms"),
            "{error}"
        );
    }

    #[test]
    fn the_host_uses_oci_names() {
        let host = Platform::host().to_string();
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        assert_eq!(host, "linux/amd64");
        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        assert_eq!(host, "linux/arm64");
        #[cfg(all(windows, target_arch = "x86_64"))]
        assert!(host.starts_with("windows/amd64 up to build "), "{host}");
        assert!(!host.contains("x86_64"));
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
