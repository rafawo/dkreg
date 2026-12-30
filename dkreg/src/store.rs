// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! A folder of images that share their layers.
//!
//! The folder is an OCI image layout: `blobs/sha256` holds manifests, configs
//! and layers, and `index.json` lists the images. dkreg keeps what is its own
//! in a `dkreg` folder next to them:
//!
//! - `partial`: unfinished downloads
//! - `used`: an empty file per image, whose modification time is its last use
//! - `locks`, `store.lock`, `index.lock`: see below
//!
//! Locks are taken in this order. `store.lock` is shared while blobs are added
//! and exclusive while unused ones are deleted, so that a blob can't disappear
//! before the image it belongs to is listed. `locks/<digest>` lets one program
//! at a time download a blob. `index.lock` guards short reads and writes of
//! `index.json`.

use std::{
    collections::{HashMap, HashSet},
    fmt, fs,
    fs::File,
    io::{self, Read, Write},
    ops::Deref,
    path::{Path, PathBuf},
    sync::Arc,
    time::SystemTime,
};

use fs4::FileExt;

use crate::{
    Descriptor, Digest, Error, Image, ImageConfig, ImageIndex, ImageRef, Layer, Manifest, Platform,
    Result, media_type,
};

/// Holds the image name of an entry in `index.json`.
const NAME: &str = "org.opencontainers.image.ref.name";
/// Holds the digest of the image index the image was picked from.
const INDEX_DIGEST: &str = "io.github.rafawo.dkreg.index";

/// Names the path in the message of an I/O error.
fn at<T>(path: &Path, result: io::Result<T>) -> Result<T> {
    result.map_err(|e| Error::Io(io::Error::new(e.kind(), format!("{}: {e}", path.display()))))
}

/// Turns "file not found" into `None`.
fn found<T>(result: io::Result<T>) -> io::Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// Held until it is dropped, which closes the file and so releases the lock.
pub(crate) struct Lock(#[allow(dead_code)] File);

/// Opens a file that has no content, with the access that locking it and setting
/// its time need on Windows.
fn open_empty(path: &Path) -> io::Result<File> {
    File::options()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(path)
}

fn lock(path: &Path, exclusive: bool) -> Result<Lock> {
    let file = at(path, open_empty(path))?;
    let locked = if exclusive {
        FileExt::lock(&file)
    } else {
        FileExt::lock_shared(&file)
    };
    at(path, locked)?;
    Ok(Lock(file))
}

/// A folder of images on disk, in which every layer exists only once.
///
/// Several threads and programs can use the same folder at the same time. A
/// layer that two of them need is downloaded once. Nothing is deleted until you
/// call [`remove`](Self::remove) and [`prune`](Self::prune).
///
/// ```no_run
/// use dkreg::{ImageStore, Platform};
///
/// let store = ImageStore::open("images")?;
/// for image in store.images()? {
///     println!("{} {} bytes", image.name(), image.size()?);
/// }
/// // Use an image without asking the registry.
/// let name = "mcr.microsoft.com/windows/nanoserver:ltsc2025".parse()?;
/// if let Some(image) = store.find(&name, &Platform::host())? {
///     println!("{}", image.digest());
/// }
/// # Ok::<(), dkreg::Error>(())
/// ```
#[derive(Clone)]
pub struct ImageStore {
    root: Arc<Path>,
}

impl ImageStore {
    /// Opens the store in `folder`, and creates it if needed.
    pub fn open(folder: impl AsRef<Path>) -> Result<Self> {
        let folder = folder.as_ref();
        for part in ["blobs/sha256", "dkreg/partial", "dkreg/used", "dkreg/locks"] {
            let path = folder.join(part);
            at(&path, fs::create_dir_all(&path))?;
        }
        // An absolute path keeps working if the program changes its folder.
        let store = Self {
            root: at(folder, std::path::absolute(folder))?.into(),
        };
        let _lock = store.lock_index(true)?;
        let layout = store.root.join("oci-layout");
        if !layout.exists() {
            store.replace(&layout, br#"{"imageLayoutVersion":"1.0.0"}"#)?;
        }
        if !store.root.join("index.json").exists() {
            store.write_index(&ImageIndex::new(Vec::new()))?;
        }
        Ok(store)
    }

    /// Opens the current user's store, which every program that uses dkreg
    /// shares by default. See [`default_folder`](Self::default_folder).
    pub fn open_default() -> Result<Self> {
        let folder = Self::default_folder().ok_or_else(|| {
            Error::Io(io::Error::new(
                io::ErrorKind::NotFound,
                "the user has no home folder to keep images in",
            ))
        })?;
        Self::open(folder)
    }

    /// Where the current user's store is: `%LOCALAPPDATA%\dkreg` on Windows,
    /// `~/Library/Application Support/dkreg` on macOS, and `~/.local/share/dkreg`
    /// or its `$XDG_DATA_HOME` equivalent elsewhere.
    pub fn default_folder() -> Option<PathBuf> {
        let folder = |name| {
            let value = std::env::var_os(name).map(PathBuf::from);
            value.filter(|path| path.is_absolute())
        };
        let data = if cfg!(windows) {
            folder("LOCALAPPDATA")
        } else if cfg!(target_os = "macos") {
            folder("HOME").map(|home| home.join("Library/Application Support"))
        } else {
            folder("XDG_DATA_HOME").or_else(|| Some(folder("HOME")?.join(".local/share")))
        };
        data.map(|data| data.join("dkreg"))
    }

    /// The folder of the store.
    pub fn folder(&self) -> &Path {
        &self.root
    }

    /// Every image in the store. An image whose manifest or config is missing
    /// or damaged is left out.
    pub fn images(&self) -> Result<Vec<StoredImage>> {
        let entries = self.read_index()?.manifests;
        let mut images = Vec::new();
        for entry in &entries {
            images.extend(self.load(entry)?);
        }
        Ok(images)
    }

    /// Finds an image without using the network, picking the best match for
    /// `platform` as a pull would. Counts as using the image.
    ///
    /// The image can lack layers that were skipped or deleted; see
    /// [`StoredLayer::is_stored`].
    pub fn find(&self, name: &ImageRef, platform: &Platform) -> Result<Option<StoredImage>> {
        let mut entries = self.read_index()?.manifests;
        entries.retain(|entry| entry_name(entry).as_ref() == Some(name));
        let Ok(entry) = platform.select(&entries) else {
            return Ok(None);
        };
        let image = self.load(entry)?;
        if image.is_some() {
            self.touch(&entry.digest)?;
        }
        Ok(image)
    }

    /// Takes an image off the list, for every platform it was pulled for, and
    /// tells whether it was there. Its layers stay until the next
    /// [`prune`](Self::prune).
    pub fn remove(&self, name: &ImageRef) -> Result<bool> {
        let _lock = self.lock_index(true)?;
        let mut index = self.parse_index()?;
        let before = index.manifests.len();
        index
            .manifests
            .retain(|entry| entry_name(entry).as_ref() != Some(name));
        let removed = index.manifests.len() < before;
        if removed {
            self.write_index(&index)?;
        }
        Ok(removed)
    }

    /// Deletes layers that no image uses, and unfinished downloads. Waits for
    /// running pulls to finish first.
    pub fn prune(&self) -> Result<Pruned> {
        self.prune_to(u64::MAX)
    }

    /// Like [`prune`](Self::prune), and then removes the images that were not
    /// used for the longest time until the store takes at most `max_bytes`.
    pub fn prune_to(&self, max_bytes: u64) -> Result<Pruned> {
        let _store = lock(&self.own("store.lock"), true)?;
        let _index = self.lock_index(true)?;
        let mut index = self.parse_index()?;
        let mut pruned = Pruned::default();

        let mut sizes = HashMap::new();
        for (path, size) in self.files("blobs/sha256")? {
            sizes.insert(path, size);
        }
        let mut images = Vec::new();
        for entry in &index.manifests {
            let mut blobs = HashSet::new();
            self.reach(&entry.digest, &mut blobs, 0)?;
            images.push((self.last_used(&entry.digest)?, entry.clone(), blobs));
        }
        images.sort_by_key(|(used, ..)| *used);

        let mut users: HashMap<PathBuf, usize> = HashMap::new();
        for blob in images.iter().flat_map(|(.., blobs)| blobs) {
            *users.entry(self.blob_path(blob)).or_default() += 1;
        }
        let mut total: u64 = sizes
            .iter()
            .filter(|(path, _)| users.contains_key(*path))
            .map(|(_, size)| size)
            .sum();
        for (_, entry, blobs) in &images {
            if total <= max_bytes {
                break;
            }
            for path in blobs.iter().map(|blob| self.blob_path(blob)) {
                let count = users.get_mut(&path).expect("counted above");
                *count -= 1;
                if *count == 0 {
                    users.remove(&path);
                    total -= sizes.get(&path).copied().unwrap_or(0);
                }
            }
            index.manifests.retain(|other| other != entry);
            pruned.images.extend(entry_name(entry));
        }

        // Update the list first: an image must not point to deleted content.
        if !pruned.images.is_empty() {
            self.write_index(&index)?;
        }
        for (path, size) in sizes {
            if !users.contains_key(&path) {
                at(&path, fs::remove_file(&path))?;
                pruned.freed += size;
            }
        }
        for (path, size) in self.files("dkreg/partial")? {
            at(&path, fs::remove_file(&path))?;
            pruned.freed += size;
        }
        // No download is running, so nobody holds these.
        for (path, _) in self.files("dkreg/locks")? {
            at(&path, fs::remove_file(&path))?;
        }
        let listed: HashSet<_> = index.manifests.iter().map(|e| e.digest.hex()).collect();
        for (path, _) in self.files("dkreg/used")? {
            let name = path.file_name().and_then(|name| name.to_str());
            if name.is_none_or(|name| !listed.contains(name)) {
                at(&path, fs::remove_file(&path))?;
            }
        }
        Ok(pruned)
    }

    /// Collects a manifest and everything it points to.
    fn reach(&self, digest: &Digest, blobs: &mut HashSet<Digest>, depth: u32) -> Result<()> {
        if !blobs.insert(*digest) || depth > 4 {
            return Ok(());
        }
        let Some(manifest) = self.read_small(digest)? else {
            return Ok(());
        };
        match Manifest::parse(&manifest) {
            Ok(Manifest::Image(image)) => {
                blobs.insert(image.config.digest);
                blobs.extend(image.layers.iter().map(|layer| layer.digest));
            }
            Ok(Manifest::Index(index)) => {
                for entry in &index.manifests {
                    self.reach(&entry.digest, blobs, depth + 1)?;
                }
            }
            Err(_) => {}
        }
        Ok(())
    }

    fn load(&self, entry: &Descriptor) -> Result<Option<StoredImage>> {
        let Some(name) = entry_name(entry) else {
            return Ok(None);
        };
        let Some(manifest) = self.read_small(&entry.digest)? else {
            return Ok(None);
        };
        let Ok(Manifest::Image(manifest)) = Manifest::parse(&manifest) else {
            return Ok(None);
        };
        let Some(config) = self.read_small(&manifest.config.digest)? else {
            return Ok(None);
        };
        let index = entry.annotations.get(INDEX_DIGEST);
        let index = index.and_then(|digest| digest.parse().ok());
        let image = ImageConfig::parse(&config)
            .and_then(|config| Image::new(entry.digest, index, manifest, config));
        Ok(image.ok().map(|image| StoredImage {
            store: self.clone(),
            name,
            image,
        }))
    }

    /// Lists an image whose blobs are in place. It replaces what the same name
    /// led to before on the same platform.
    #[cfg_attr(not(feature = "oci-client"), allow(dead_code))]
    pub(crate) fn add(&self, name: &ImageRef, raw: &[u8], image: Image) -> Result<StoredImage> {
        let digest = *image.digest();
        let path = self.blob_path(&digest);
        if self.read_small(&digest)?.is_none() {
            self.replace(&path, raw)?;
        }
        let kind = image.manifest().media_type.as_deref();
        let kind = kind.unwrap_or(media_type::OCI_MANIFEST);
        let mut entry = Descriptor::new(kind, digest, raw.len() as u64);
        entry.platform = Some(image.config().platform.clone());
        entry.annotations.insert(NAME.into(), name.to_string());
        if let Some(index) = image.index_digest() {
            entry
                .annotations
                .insert(INDEX_DIGEST.into(), index.to_string());
        }
        self.touch(&digest)?;

        let _lock = self.lock_index(true)?;
        let mut index = self.parse_index()?;
        let same_platform = |other: &Descriptor| match (&entry.platform, &other.platform) {
            (Some(a), Some(b)) => a.same_target(b),
            _ => false,
        };
        index
            .manifests
            .retain(|other| entry_name(other).as_ref() != Some(name) || !same_platform(other));
        index.manifests.push(entry);
        self.write_index(&index)?;
        Ok(StoredImage {
            store: self.clone(),
            name: name.clone(),
            image,
        })
    }

    /// Reads a manifest or config. A damaged one counts as missing.
    pub(crate) fn read_small(&self, digest: &Digest) -> Result<Option<Vec<u8>>> {
        let path = self.blob_path(digest);
        let content = at(&path, found(fs::read(&path)))?;
        Ok(content.filter(|content| Digest::of(content) == *digest))
    }

    /// Whether the content is there in full. It was verified when it was
    /// stored, so only the size is checked.
    pub(crate) fn has(&self, blob: &Descriptor) -> Result<bool> {
        let path = self.blob_path(&blob.digest);
        let metadata = at(&path, found(fs::metadata(&path)))?;
        Ok(metadata.is_some_and(|m| m.len() == blob.size))
    }

    pub(crate) fn blob_path(&self, digest: &Digest) -> PathBuf {
        self.root.join("blobs").join("sha256").join(digest.hex())
    }

    #[cfg_attr(not(feature = "oci-client"), allow(dead_code))]
    pub(crate) fn partial_path(&self, digest: &Digest) -> PathBuf {
        self.own("partial").join(digest.hex())
    }

    /// Keeps blobs from being deleted while it is held.
    pub(crate) fn lock_blobs(&self) -> Result<Lock> {
        lock(&self.own("store.lock"), false)
    }

    /// Held by whoever downloads or deletes this blob.
    pub(crate) fn lock_blob(&self, digest: &Digest) -> Result<Lock> {
        lock(&self.own("locks").join(digest.hex()), true)
    }

    fn lock_index(&self, exclusive: bool) -> Result<Lock> {
        lock(&self.own("index.lock"), exclusive)
    }

    fn own(&self, name: &str) -> PathBuf {
        self.root.join("dkreg").join(name)
    }

    fn read_index(&self) -> Result<ImageIndex> {
        let _lock = self.lock_index(false)?;
        self.parse_index()
    }

    /// Needs the index lock.
    fn parse_index(&self) -> Result<ImageIndex> {
        let path = self.root.join("index.json");
        let json = at(&path, fs::read(&path))?;
        serde_json::from_slice(&json)
            .map_err(|e| Error::InvalidManifest(format!("{}: {e}", path.display())))
    }

    /// Needs the index lock.
    fn write_index(&self, index: &ImageIndex) -> Result<()> {
        let json = serde_json::to_vec(index).map_err(|e| Error::Io(e.into()))?;
        self.replace(&self.root.join("index.json"), &json)
    }

    /// Writes a whole file, so that a crash leaves the old or the new content.
    fn replace(&self, path: &Path, content: &[u8]) -> Result<()> {
        use std::sync::atomic::{AtomicU32, Ordering};
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!("{}-{unique}.tmp", std::process::id());
        let new = self.own("partial").join(name);
        let written = File::create(&new).and_then(|mut file| {
            file.write_all(content)?;
            file.sync_all()
        });
        at(&new, written)?;
        at(path, fs::rename(&new, path))
    }

    fn touch(&self, manifest: &Digest) -> Result<()> {
        let path = self.own("used").join(manifest.hex());
        at(
            &path,
            open_empty(&path).and_then(|f| f.set_modified(SystemTime::now())),
        )
    }

    fn last_used(&self, manifest: &Digest) -> Result<SystemTime> {
        let path = self.own("used").join(manifest.hex());
        let metadata = at(&path, found(fs::metadata(&path)))?;
        let time = metadata.map(|m| at(&path, m.modified())).transpose()?;
        Ok(time.unwrap_or(SystemTime::UNIX_EPOCH))
    }

    fn files(&self, folder: &str) -> Result<Vec<(PathBuf, u64)>> {
        let folder = self.root.join(folder);
        let list = || {
            let mut files = Vec::new();
            for entry in fs::read_dir(&folder)? {
                let entry = entry?;
                let metadata = entry.metadata()?;
                if metadata.is_file() {
                    files.push((entry.path(), metadata.len()));
                }
            }
            Ok(files)
        };
        at(&folder, list())
    }
}

impl fmt::Debug for ImageStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("ImageStore").field(&self.root).finish()
    }
}

fn entry_name(entry: &Descriptor) -> Option<ImageRef> {
    entry.annotations.get(NAME)?.parse().ok()
}

/// What [`ImageStore::prune`] deleted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Pruned {
    /// How many bytes were freed.
    pub freed: u64,
    /// The images that were removed to get below the size limit.
    pub images: Vec<ImageRef>,
}

/// An image in an [`ImageStore`]. Dereferences to its [`Image`].
#[derive(Clone, Debug)]
pub struct StoredImage {
    store: ImageStore,
    name: ImageRef,
    image: Image,
}

impl StoredImage {
    /// The name the image was pulled by.
    pub fn name(&self) -> &ImageRef {
        &self.name
    }

    /// The layers, base layer first.
    pub fn layers(&self) -> impl DoubleEndedIterator<Item = StoredLayer<'_>> + ExactSizeIterator {
        self.image.layers().iter().map(|layer| StoredLayer {
            store: &self.store,
            layer,
        })
    }

    /// The bytes on disk of the layers that are stored. Images that share
    /// layers each count them.
    pub fn size(&self) -> Result<u64> {
        let mut size = 0;
        for layer in self.layers() {
            if layer.is_stored()? {
                size += layer.descriptor().size;
            }
        }
        Ok(size)
    }

    /// When the image was last pulled or found.
    pub fn last_used(&self) -> Result<SystemTime> {
        self.store.last_used(self.image.digest())
    }
}

impl Deref for StoredImage {
    type Target = Image;

    fn deref(&self) -> &Image {
        &self.image
    }
}

/// A layer of a [`StoredImage`]. Dereferences to its [`Layer`].
#[derive(Clone, Copy, Debug)]
pub struct StoredLayer<'a> {
    store: &'a ImageStore,
    layer: &'a Layer,
}

impl<'a> StoredLayer<'a> {
    /// Opens the layer as the registry sent it, usually a compressed tar. Its
    /// media type tells the compression.
    ///
    /// Fails with [`Error::NotFound`] if the layer was skipped or deleted.
    pub fn open(&self) -> Result<impl Read + io::Seek + Send + use<>> {
        let path = self.store.blob_path(self.layer.digest());
        let file = at(&path, found(File::open(&path)))?;
        file.ok_or_else(|| Error::NotFound(format!("layer {} in the store", self.layer.digest())))
    }

    /// Where the layer is, or would be if it is not stored. Don't change the
    /// file, because other images can share it.
    pub fn path(&self) -> PathBuf {
        self.store.blob_path(self.layer.digest())
    }

    /// Whether the layer is in the store.
    pub fn is_stored(&self) -> Result<bool> {
        self.store.has(&self.layer.descriptor)
    }

    /// Deletes the layer from the store, for example after unpacking it. Another
    /// image that has the same layer loses it too, and downloads it again on its
    /// next pull.
    pub fn delete_download(&self) -> Result<()> {
        let _blobs = self.store.lock_blobs()?;
        let _blob = self.store.lock_blob(self.layer.digest())?;
        let path = self.store.blob_path(self.layer.digest());
        at(&path, found(fs::remove_file(&path)))?;
        Ok(())
    }

    /// The layer, for as long as the image is borrowed.
    pub fn layer(&self) -> &'a Layer {
        self.layer
    }
}

impl Deref for StoredLayer<'_> {
    type Target = Layer;

    fn deref(&self) -> &Layer {
        self.layer
    }
}
