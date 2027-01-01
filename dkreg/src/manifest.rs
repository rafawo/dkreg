// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

use std::{collections::BTreeMap, fmt};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Digest, Error, Hasher, Result};

/// The media types dkreg understands.
pub mod media_type {
    /// A Docker manifest list: one image for several platforms.
    pub const DOCKER_INDEX: &str = "application/vnd.docker.distribution.manifest.list.v2+json";
    /// A Docker image manifest.
    pub const DOCKER_MANIFEST: &str = "application/vnd.docker.distribution.manifest.v2+json";
    /// An OCI image index: one image for several platforms.
    pub const OCI_INDEX: &str = "application/vnd.oci.image.index.v1+json";
    /// An OCI image manifest.
    pub const OCI_MANIFEST: &str = "application/vnd.oci.image.manifest.v1+json";
}

/// Points at content in a registry: its type, digest and size.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Descriptor {
    /// What the content is. For a layer it also tells the compression.
    pub media_type: String,
    /// The digest of the content.
    pub digest: Digest,
    /// The size of the content in bytes.
    pub size: u64,
    /// Other places to download the content from, used by older Windows images.
    #[serde(
        default,
        deserialize_with = "or_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub urls: Vec<String>,
    /// Extra key and value pairs.
    #[serde(
        default,
        deserialize_with = "or_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub annotations: BTreeMap<String, String>,
    /// The platform of an entry in an image index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub platform: Option<ImagePlatform>,
    /// Fields of other tools, kept when the store rewrites its list.
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

impl Descriptor {
    /// A descriptor with only the required fields.
    pub fn new(media_type: &str, digest: Digest, size: u64) -> Self {
        Self {
            media_type: media_type.to_owned(),
            digest,
            size,
            urls: Vec::new(),
            annotations: BTreeMap::new(),
            platform: None,
            other: BTreeMap::new(),
        }
    }
}

/// The platform an image was built for.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ImagePlatform {
    /// The CPU architecture, such as `amd64`.
    #[serde(default)]
    pub architecture: String,
    /// The operating system, such as `windows`.
    #[serde(default)]
    pub os: String,
    /// The Windows version, such as `10.0.26100.34034`.
    #[serde(
        default,
        rename = "os.version",
        skip_serializing_if = "Option::is_none"
    )]
    pub os_version: Option<String>,
    /// Features the system needs, such as `win32k`.
    #[serde(
        default,
        rename = "os.features",
        deserialize_with = "or_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub os_features: Vec<String>,
    /// The architecture variant, such as `v8`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub variant: Option<String>,
}

impl ImagePlatform {
    /// A platform by its OCI names, such as `linux` and `arm64`.
    pub fn new(os: &str, architecture: &str) -> Self {
        Self {
            os: os.to_owned(),
            architecture: architecture.to_owned(),
            ..Self::default()
        }
    }

    /// The variant, or the one that the architecture implies.
    pub(crate) fn known_variant(&self) -> Option<&str> {
        known_variant(&self.architecture, self.variant.as_deref())
    }

    /// Fills in what this platform leaves out.
    pub(crate) fn or(self, other: &Self) -> Self {
        let text = |a: String, b: &String| if a.is_empty() { b.clone() } else { a };
        Self {
            architecture: text(self.architecture, &other.architecture),
            os: text(self.os, &other.os),
            os_version: self.os_version.or_else(|| other.os_version.clone()),
            variant: self.variant.or_else(|| other.variant.clone()),
            os_features: if self.os_features.is_empty() {
                other.os_features.clone()
            } else {
                self.os_features
            },
        }
    }

    /// Whether an image for this platform replaces one for `other`: everything
    /// but the revision of the Windows version is the same.
    pub(crate) fn same_target(&self, other: &Self) -> bool {
        fn key(p: &ImagePlatform) -> (&str, &str, Option<&str>, Option<&str>) {
            let version = p.os_version.as_deref();
            let build = version.map(|v| v.match_indices('.').nth(2).map_or(v, |(i, _)| &v[..i]));
            (&p.os, &p.architecture, p.known_variant(), build)
        }
        key(self) == key(other)
    }
}

/// An `arm64` image without a variant is `v8`, and an `arm` one is `v7`.
pub(crate) fn known_variant<'a>(architecture: &str, variant: Option<&'a str>) -> Option<&'a str> {
    variant.or(match architecture {
        "arm64" => Some("v8"),
        "arm" => Some("v7"),
        _ => None,
    })
}

impl fmt::Display for ImagePlatform {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.os, self.architecture)?;
        if let Some(variant) = &self.variant {
            write!(f, "/{variant}")?;
        }
        if let Some(version) = &self.os_version {
            write!(f, " {version}")?;
        }
        Ok(())
    }
}

/// The list of platforms an image is available for.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ImageIndex {
    /// Always 2.
    pub schema_version: u32,
    /// The media type, which OCI images may leave out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// One entry per platform. Entries whose digest isn't SHA-256 are left out.
    #[serde(deserialize_with = "supported")]
    pub manifests: Vec<Descriptor>,
    #[serde(flatten)]
    other: BTreeMap<String, Value>,
}

impl ImageIndex {
    pub(crate) fn new(manifests: Vec<Descriptor>) -> Self {
        Self {
            schema_version: 2,
            media_type: Some(media_type::OCI_INDEX.to_owned()),
            manifests,
            other: BTreeMap::new(),
        }
    }
}

/// The config and layers of an image for one platform.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ImageManifest {
    /// Always 2.
    pub schema_version: u32,
    /// The media type, which OCI images may leave out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// The image config.
    pub config: Descriptor,
    /// The layers, base layer first.
    #[serde(deserialize_with = "or_default")]
    pub layers: Vec<Descriptor>,
}

/// What a registry returns for an image name.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
// Only ever held one at a time, so boxing would save nothing.
#[allow(clippy::large_enum_variant)]
pub enum Manifest {
    /// An image for several platforms.
    Index(ImageIndex),
    /// An image for one platform.
    Image(ImageManifest),
}

impl Manifest {
    /// Parses a Docker (schema 2) or OCI manifest.
    pub fn parse(json: &[u8]) -> Result<Self> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Kind {
            schema_version: u32,
            media_type: Option<String>,
            manifests: Option<serde::de::IgnoredAny>,
            layers: Option<serde::de::IgnoredAny>,
            config: Option<serde::de::IgnoredAny>,
        }
        let kind: Kind = parse(json)?;
        if kind.schema_version != 2 {
            return Err(Error::InvalidManifest(format!(
                "schema version {} is not supported",
                kind.schema_version
            )));
        }
        // Content that reads as both kinds could be used to show different
        // images to different clients, so it is refused.
        let is_index = kind.manifests.is_some();
        if is_index == (kind.layers.is_some() || kind.config.is_some()) {
            return Err(Error::InvalidManifest(
                "it is neither an image index nor an image manifest".into(),
            ));
        }
        let media_type_fits = match kind.media_type.as_deref() {
            None => true,
            Some(media_type::DOCKER_INDEX | media_type::OCI_INDEX) => is_index,
            Some(media_type::DOCKER_MANIFEST | media_type::OCI_MANIFEST) => !is_index,
            Some(_) => false,
        };
        if !media_type_fits {
            return Err(Error::InvalidManifest(format!(
                "media type {:?} does not fit its content",
                kind.media_type.unwrap_or_default()
            )));
        }
        Ok(if is_index {
            Manifest::Index(parse(json)?)
        } else {
            Manifest::Image(parse(json)?)
        })
    }
}

/// The parts of an image config that describe its platform and layers.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct ImageConfig {
    /// The platform the image was built for.
    #[serde(flatten)]
    pub platform: ImagePlatform,
    /// The layers by the digest of their uncompressed content.
    pub rootfs: RootFs,
}

impl ImageConfig {
    /// Parses an image config.
    pub fn parse(json: &[u8]) -> Result<Self> {
        parse(json)
    }
}

/// The `rootfs` section of an image config.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct RootFs {
    /// The digest of each uncompressed layer tar, base layer first.
    #[serde(default, deserialize_with = "or_default")]
    pub diff_ids: Vec<Digest>,
}

/// One layer of an [`Image`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Layer {
    pub(crate) descriptor: Descriptor,
    diff_id: Digest,
    chain_id: Digest,
}

impl Layer {
    /// Where to download the layer, and how large it is.
    pub fn descriptor(&self) -> &Descriptor {
        &self.descriptor
    }

    /// The digest of the layer as the registry stores it, usually compressed.
    pub fn digest(&self) -> Digest {
        self.descriptor.digest
    }

    /// The digest of the uncompressed layer tar.
    pub fn diff_id(&self) -> Digest {
        self.diff_id
    }

    /// Identifies this layer together with every layer below it. Two unpacked
    /// layers with the same chain ID are interchangeable.
    pub fn chain_id(&self) -> Digest {
        self.chain_id
    }
}

/// An image for one platform, resolved from its name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Image {
    digest: Digest,
    index_digest: Option<Digest>,
    platform: ImagePlatform,
    manifest: ImageManifest,
    config: ImageConfig,
    layers: Vec<Layer>,
}

impl Image {
    /// Combines a manifest with its config. Fails if they don't describe the
    /// same number of layers. `listed` is the platform in the image index, which
    /// is what the image was picked by; some configs leave it out.
    pub(crate) fn new(
        digest: Digest,
        index_digest: Option<Digest>,
        listed: Option<ImagePlatform>,
        manifest: ImageManifest,
        config: ImageConfig,
    ) -> Result<Self> {
        let diff_ids = &config.rootfs.diff_ids;
        if diff_ids.len() != manifest.layers.len() {
            return Err(Error::InvalidManifest(format!(
                "the manifest has {} layers and the config has {}",
                manifest.layers.len(),
                diff_ids.len()
            )));
        }
        let mut layers: Vec<Layer> = Vec::with_capacity(diff_ids.len());
        for (descriptor, diff_id) in manifest.layers.iter().zip(diff_ids) {
            let chain_id = match layers.last() {
                None => *diff_id,
                Some(parent) => {
                    let mut hasher = Hasher::new();
                    hasher.update(format!("{} {diff_id}", parent.chain_id).as_bytes());
                    hasher.finish()
                }
            };
            layers.push(Layer {
                descriptor: descriptor.clone(),
                diff_id: *diff_id,
                chain_id,
            });
        }
        Ok(Self {
            digest,
            index_digest,
            platform: listed.unwrap_or_default().or(&config.platform),
            manifest,
            config,
            layers,
        })
    }

    /// The digest of the manifest for this platform.
    pub fn digest(&self) -> Digest {
        self.digest
    }

    /// The digest of the image index the platform was picked from, if the name
    /// led to one.
    pub fn index_digest(&self) -> Option<Digest> {
        self.index_digest
    }

    /// The platform the image is for: what the image index says, completed from
    /// the config.
    pub fn platform(&self) -> &ImagePlatform {
        &self.platform
    }

    /// The manifest.
    pub fn manifest(&self) -> &ImageManifest {
        &self.manifest
    }

    /// The config.
    pub fn config(&self) -> &ImageConfig {
        &self.config
    }

    /// The layers, base layer first.
    pub fn layers(&self) -> &[Layer] {
        &self.layers
    }
}

fn parse<'a, T: Deserialize<'a>>(json: &'a [u8]) -> Result<T> {
    serde_json::from_slice(json).map_err(|e| Error::InvalidManifest(e.to_string()))
}

/// Registries write `null` for some empty lists.
fn or_default<'de, D, T>(deserializer: D) -> std::result::Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Default + Deserialize<'de>,
{
    Ok(Option::deserialize(deserializer)?.unwrap_or_default())
}

/// Skips entries with another kind of digest, which would make the rest of the
/// index unreadable.
fn supported<'de, D>(deserializer: D) -> std::result::Result<Vec<Descriptor>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let mut entries: Vec<Value> = or_default(deserializer)?;
    entries.retain(|entry| {
        let digest = entry["digest"].as_str();
        digest.is_none_or(|digest| digest.starts_with("sha256:"))
    });
    let entries = entries.into_iter().map(Descriptor::deserialize);
    entries
        .collect::<std::result::Result<_, _>>()
        .map_err(serde::de::Error::custom)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor() -> serde_json::Value {
        serde_json::json!({"mediaType": "t", "digest": Digest::of(b"a"), "size": 1, "urls": null})
    }

    #[test]
    fn tells_the_kinds_apart() {
        let index = serde_json::json!({"schemaVersion": 2, "manifests": [descriptor()]});
        let image = serde_json::json!({
            "schemaVersion": 2, "mediaType": media_type::DOCKER_MANIFEST,
            "config": descriptor(), "layers": [descriptor()],
        });
        let parse = |v: &serde_json::Value| Manifest::parse(v.to_string().as_bytes());
        assert!(matches!(parse(&index), Ok(Manifest::Index(_))));
        assert!(matches!(parse(&image), Ok(Manifest::Image(_))));

        let mut both = image.clone();
        both["manifests"] = serde_json::json!([]);
        let mut wrong_type = image.clone();
        wrong_type["mediaType"] = media_type::OCI_INDEX.into();
        let mut old = image;
        old["schemaVersion"] = 1.into();
        for bad in [
            both,
            wrong_type,
            old,
            serde_json::json!({"schemaVersion": 2}),
        ] {
            assert!(
                matches!(parse(&bad), Err(Error::InvalidManifest(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn keeps_what_other_tools_wrote() {
        let mut entry = descriptor();
        entry.as_object_mut().unwrap().remove("urls");
        entry["artifactType"] = "x".into();
        let mut other_digest = entry.clone();
        other_digest["digest"] = format!("sha512:{}", "0".repeat(128)).into();
        let mut index = serde_json::json!({
            "schemaVersion": 2, "manifests": [other_digest, entry],
            "annotations": {"a": "b"}, "subject": null,
        });
        let parsed: ImageIndex = parse(index.to_string().as_bytes()).unwrap();
        index["manifests"] = serde_json::json!([entry]);
        assert_eq!(serde_json::to_value(parsed).unwrap(), index);
    }

    #[test]
    fn chain_ids_follow_the_specification() {
        let (a, b, c) = (Digest::of(b"a"), Digest::of(b"b"), Digest::of(b"c"));
        let layer = || Descriptor::new("t", Digest::of(b"z"), 1);
        let manifest = ImageManifest {
            schema_version: 2,
            media_type: None,
            config: layer(),
            layers: vec![layer(), layer(), layer()],
        };
        let config = ImageConfig {
            platform: ImagePlatform::default(),
            rootfs: RootFs {
                diff_ids: vec![a, b, c],
            },
        };
        let image = Image::new(a, None, None, manifest.clone(), config.clone()).unwrap();
        let ab = Digest::of(format!("{a} {b}").as_bytes());
        let abc = Digest::of(format!("{ab} {c}").as_bytes());
        let chain: Vec<_> = image.layers().iter().map(|l| l.chain_id()).collect();
        assert_eq!(chain, [a, ab, abc]);

        let mut short = config;
        short.rootfs.diff_ids.pop();
        assert!(Image::new(a, None, None, manifest, short).is_err());
    }
}
