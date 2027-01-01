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
//! - `version`: the version of this layout
//! - `locks`, `store.lock`, `index.lock`: see below
//!
//! Whoever needs a blob to stay holds a shared lock on `locks/<digest>` (a
//! [`Lease`]), and blobs are only deleted under an exclusive lock on it. Nobody
//! ever waits for these locks. They are taken while holding `store.lock`, shared
//! to use blobs and exclusive to delete them, which makes it safe to delete the
//! lock files as well. Nobody does slow work with a shared `store.lock`.
//!
//! `locks/<digest>.get` is held by the one program that downloads the blob. The
//! others wait for it, without holding any other lock that someone waits for.
//!
//! `index.lock` guards short reads and writes of `index.json`. It is taken
//! after `store.lock`.

use std::{
    collections::{HashMap, HashSet},
    fmt, fs,
    fs::File,
    io::{self, Read, Write},
    ops::Deref,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::SystemTime,
};

use fs4::FileExt;

use crate::{
    Descriptor, Digest, Error, Hasher, Image, ImageConfig, ImageIndex, ImagePlatform, ImageRef,
    Layer, Manifest, Platform, Result, media_type,
};

/// Holds the image name of an entry in `index.json`.
const NAME: &str = "org.opencontainers.image.ref.name";
/// Holds the digest of the image index the image was picked from.
const INDEX_DIGEST: &str = "io.github.rafawo.dkreg.index";
/// The layout of the `dkreg` folder. Programs that know another one must not
/// touch the store.
const VERSION: &str = "1";
/// No manifest or config is larger than this.
const MAX_SMALL: u64 = 32 * 1024 * 1024;

/// Names the path in the message of an I/O error.
pub(crate) fn at<T>(path: &Path, result: io::Result<T>) -> Result<T> {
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

/// Takes an exclusive lock, unless someone else has any lock on the file.
fn try_lock(path: &Path, file: File) -> Result<Option<Lock>> {
    match FileExt::try_lock(&file) {
        Ok(()) => Ok(Some(Lock(file))),
        Err(fs4::TryLockError::WouldBlock) => Ok(None),
        Err(fs4::TryLockError::Error(e)) => at(path, Err(e)),
    }
}

/// Keeps blobs from being deleted while it exists, also by other programs.
pub(crate) struct Lease {
    pub store: ImageStore,
    locks: Mutex<HashMap<Digest, Lock>>,
}

impl Lease {
    pub fn new(store: &ImageStore) -> Self {
        Self {
            store: store.clone(),
            locks: Mutex::default(),
        }
    }

    fn locks(&self) -> std::sync::MutexGuard<'_, HashMap<Digest, Lock>> {
        self.locks.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Adds blobs, whether or not they are stored yet.
    #[cfg_attr(not(feature = "oci-client"), allow(dead_code))]
    pub fn hold(&self, blobs: impl IntoIterator<Item = Digest>) -> Result<()> {
        let _store = lock(&self.store.own("store.lock"), false)?;
        self.hold_locked(blobs)
    }

    /// Needs the store lock.
    fn hold_locked(&self, blobs: impl IntoIterator<Item = Digest>) -> Result<()> {
        let mut locks = self.locks();
        for blob in blobs {
            if let std::collections::hash_map::Entry::Vacant(entry) = locks.entry(blob) {
                entry.insert(lock(&self.store.lock_path(&blob), false)?);
            }
        }
        Ok(())
    }
}

impl fmt::Debug for Lease {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("Lease").field(&self.store.root).finish()
    }
}

/// A folder of images on disk, in which every layer exists only once.
///
/// Several threads and programs can use the same folder at the same time. A
/// layer that two of them need is downloaded once. Nothing is deleted until you
/// call [`prune`](Self::prune), which leaves alone what a [`StoredImage`] from a
/// pull or from [`find`](Self::find) still uses, in any program.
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
        // Write only what is known to be missing. After any other error, a fresh
        // file could replace one that lists images.
        let read = |path: &Path| at(path, found(fs::read(path)));
        let version = store.own("version");
        match read(&version)? {
            None => store.replace(&version, VERSION.as_bytes())?,
            Some(content) if content.trim_ascii() == VERSION.as_bytes() => {}
            Some(_) => {
                return Err(Error::InvalidManifest(format!(
                    "{} was made by another version of dkreg",
                    store.root.display()
                )));
            }
        }
        let layout = store.root.join("oci-layout");
        if read(&layout)?.is_none() {
            store.replace(&layout, br#"{"imageLayoutVersion":"1.0.0"}"#)?;
        }
        if read(&store.root.join("index.json"))?.is_none() {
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

    /// Every image in the store, except for
    /// [damaged ones](Self::damaged_images).
    ///
    /// This only lists the images: a [`prune`](Self::prune) can delete their
    /// layers at any time. Use [`find`](Self::find) to work with an image.
    pub fn images(&self) -> Result<Vec<StoredImage>> {
        let entries = self.read_index()?.manifests;
        let mut images = Vec::new();
        for entry in &entries {
            images.extend(self.load(entry)?);
        }
        Ok(images)
    }

    /// The names of the images whose manifest or config is missing or damaged.
    /// Pulling them again repairs them.
    pub fn damaged_images(&self) -> Result<Vec<ImageRef>> {
        let mut damaged = Vec::new();
        for entry in &self.read_index()?.manifests {
            if self.load(entry)?.is_none() {
                damaged.extend(entry_name(entry));
            }
        }
        Ok(damaged)
    }

    /// Finds an image without using the network, picking the best match for
    /// `platform` as a pull would. Counts as using the image, and keeps its
    /// layers from being pruned for as long as the result exists.
    ///
    /// The image can lack layers that were skipped or deleted; see
    /// [`StoredLayer::is_stored`].
    pub fn find(&self, name: &ImageRef, platform: &Platform) -> Result<Option<StoredImage>> {
        let _store = lock(&self.own("store.lock"), false)?;
        let mut entries = self.read_index()?.manifests;
        entries.retain(|entry| names(entry, name));
        let Ok(entry) = platform.select(&entries) else {
            return Ok(None);
        };
        let image = self.load(entry)?;
        if let Some(image) = &image {
            image.lease.hold_locked(blobs(&image.image))?;
            // The image is as good if the time of use can't be written.
            let _ = self.touch(&entry.digest);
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
        index.manifests.retain(|entry| !names(entry, name));
        let removed = index.manifests.len() < before;
        if removed {
            self.write_index(&index)?;
        }
        Ok(removed)
    }

    /// Deletes layers that no image uses, and unfinished downloads. Leaves alone
    /// what is in use, such as the downloads of a running pull.
    ///
    /// While [`damaged_images`](Self::damaged_images) lists an image whose
    /// manifest can't be read, unused layers stay, as they may be its own.
    pub fn prune(&self) -> Result<Pruned> {
        self.prune_to(u64::MAX)
    }

    /// Like [`prune`](Self::prune), and then removes the images that were not
    /// used for the longest time until the store takes at most `max_bytes`.
    /// Images in use stay, even if that leaves more than `max_bytes`.
    pub fn prune_to(&self, max_bytes: u64) -> Result<Pruned> {
        let _store = lock(&self.own("store.lock"), true)?;
        let _index = self.lock_index(true)?;
        let mut index = self.parse_index()?;
        let mut pruned = Pruned::default();

        let mut images = Vec::new();
        let mut damaged = false;
        for entry in &index.manifests {
            let mut blobs = HashSet::new();
            self.reach(&entry.digest, &mut blobs, 0)?;
            damaged |= self.read_small(&entry.digest)?.is_none();
            images.push((self.last_used(&entry.digest)?, entry.clone(), blobs));
        }
        images.sort_by_key(|(used, ..)| *used);
        let mut users: HashMap<Digest, usize> = HashMap::new();
        for blob in images.iter().flat_map(|(.., blobs)| blobs) {
            *users.entry(*blob).or_default() += 1;
        }

        // First what needs no change of the list, which a full disk can prevent.
        let mut sizes = HashMap::new();
        for (path, size) in self.files("blobs/sha256")? {
            // Other files are not ours.
            let Some(blob) = blob_of(&path) else { continue };
            if users.contains_key(&blob) {
                sizes.insert(blob, size);
            } else if !damaged && !self.in_use(&blob)? {
                pruned.delete(&path, size);
            }
        }
        for (path, size) in self.files("dkreg/partial")? {
            // The others are leftovers of `replace`, which needs the index lock.
            let in_use = blob_of(&path).map(|blob| self.in_use(&blob));
            if !in_use.transpose()?.unwrap_or(false) {
                pruned.delete(&path, size);
            }
        }

        let mut total: u64 = sizes.values().sum();
        let mut unused = Vec::new();
        for (_, entry, blobs) in &images {
            if total <= max_bytes {
                break;
            }
            // Images of other tools have no name that could be reported.
            let Some(name) = entry_name(entry) else {
                continue;
            };
            if self.in_use(&entry.digest)? {
                continue;
            }
            for blob in blobs {
                let count = users.get_mut(blob).expect("counted above");
                *count -= 1;
                if *count == 0 {
                    users.remove(blob);
                    if let Some(size) = sizes.remove(blob) {
                        total -= size;
                        unused.push((*blob, size));
                    }
                }
            }
            index.manifests.retain(|other| other != entry);
            pruned.images.push(RemovedImage {
                name,
                platform: entry.platform.clone().unwrap_or_default(),
                digest: entry.digest,
            });
        }
        // Update the list first: an image must not point to deleted content.
        if index.manifests.len() < images.len() {
            self.write_index(&index)?;
        }
        for (blob, size) in unused {
            if !self.in_use(&blob)? {
                pruned.delete(&self.blob_path(&blob), size);
            }
        }

        // What follows takes no space, so it doesn't matter if it fails.
        for (path, _) in self.files("dkreg/locks")? {
            // The lock of a download is only used by those who hold the other.
            let blob = blob_of(&path.with_extension(""));
            if blob.is_none_or(|blob| matches!(self.in_use(&blob), Ok(false))) {
                let _ = fs::remove_file(&path);
            }
        }
        let listed: HashSet<_> = index.manifests.iter().map(|e| e.digest).collect();
        for (path, _) in self.files("dkreg/used")? {
            if blob_of(&path).is_none_or(|image| !listed.contains(&image)) {
                let _ = fs::remove_file(&path);
            }
        }
        Ok(pruned)
    }

    /// Whether anyone has a [`Lease`] on the blob. Needs the exclusive store
    /// lock, without which the answer could change at any time.
    fn in_use(&self, blob: &Digest) -> Result<bool> {
        let path = self.lock_path(blob);
        let file = File::options().read(true).write(true).open(&path);
        match at(&path, found(file))? {
            Some(file) => Ok(try_lock(&path, file)?.is_none()),
            None => Ok(false),
        }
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
        let image = ImageConfig::parse(&config).and_then(|config| {
            Image::new(
                entry.digest,
                index,
                entry.platform.clone(),
                manifest,
                config,
            )
        });
        Ok(image.ok().map(|image| StoredImage {
            name,
            image,
            lease: Arc::new(Lease::new(self)),
        }))
    }

    /// Lists an image whose blobs are in place, and which was pulled for
    /// `platform`. It replaces what the same name led to before.
    #[cfg_attr(not(feature = "oci-client"), allow(dead_code))]
    pub(crate) fn add(
        &self,
        name: &ImageRef,
        platform: &Platform,
        raw: &[u8],
        image: Image,
        lease: Lease,
    ) -> Result<StoredImage> {
        let digest = image.digest();
        let kind = image.manifest().media_type.as_deref();
        let kind = kind.unwrap_or(media_type::OCI_MANIFEST);
        let mut entry = Descriptor::new(kind, digest, raw.len() as u64);
        entry.platform = Some(image.platform().clone());
        entry.annotations.insert(NAME.into(), name.to_string());
        let index_digest = image.index_digest().map(|digest| digest.to_string());
        if let Some(digest) = &index_digest {
            entry
                .annotations
                .insert(INDEX_DIGEST.into(), digest.clone());
        }

        // Also keeps `prune` from deleting the time of use of an image that is
        // not listed yet.
        let _lock = self.lock_index(true)?;
        self.touch(&digest)?;
        if self.read_small(&digest)?.is_none() {
            self.replace(&self.blob_path(&digest), raw)?;
        }
        let mut index = self.parse_index()?;
        index.manifests.retain(|other| {
            let Some(theirs) = other.platform.as_ref().filter(|_| names(other, name)) else {
                return !names(other, name);
            };
            // If the name has moved, `find` must not prefer what it led to before.
            let moved = match (other.annotations.get(INDEX_DIGEST), &index_digest) {
                (None, None) => other.digest != digest,
                (theirs, ours) => theirs != ours.as_ref(),
            };
            !(theirs.same_target(image.platform()) || moved && platform.matches(theirs))
        });
        index.manifests.push(entry);
        self.write_index(&index)?;
        Ok(StoredImage {
            name: name.clone(),
            image,
            lease: Arc::new(lease),
        })
    }

    /// Reads a manifest or config. A damaged one counts as missing.
    pub(crate) fn read_small(&self, digest: &Digest) -> Result<Option<Vec<u8>>> {
        let path = self.blob_path(digest);
        let size = at(&path, found(fs::metadata(&path)))?;
        if size.is_none_or(|metadata| metadata.len() > MAX_SMALL) {
            return Ok(None);
        }
        let content = at(&path, found(fs::read(&path)))?;
        Ok(content.filter(|content| Digest::of(content) == *digest))
    }

    /// Deletes a damaged blob, even if it is in use, unless someone else
    /// repaired it since `seen`.
    pub(crate) fn discard(&self, digest: &Digest, seen: &fs::Metadata) -> Result<()> {
        let _store = lock(&self.own("store.lock"), true)?;
        let path = self.blob_path(digest);
        let now = at(&path, found(fs::metadata(&path)))?;
        let same = |now: &fs::Metadata| {
            now.len() == seen.len() && now.modified().ok() == seen.modified().ok()
        };
        if now.as_ref().is_some_and(same) {
            at(&path, found(fs::remove_file(&path)))?;
        }
        Ok(())
    }

    /// Deletes a manifest or config that is damaged but counts as stored.
    #[cfg_attr(not(feature = "oci-client"), allow(dead_code))]
    pub(crate) fn discard_small(&self, blob: &Descriptor) -> Result<()> {
        let _store = lock(&self.own("store.lock"), true)?;
        if self.has(blob)? && self.read_small(&blob.digest)?.is_none() {
            let path = self.blob_path(&blob.digest);
            at(&path, found(fs::remove_file(&path)))?;
        }
        Ok(())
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

    fn lock_path(&self, blob: &Digest) -> PathBuf {
        self.own("locks").join(blob.hex())
    }

    /// Gives the right to download a blob, which the caller has a [`Lease`] on,
    /// unless someone else is doing that.
    #[cfg_attr(not(feature = "oci-client"), allow(dead_code))]
    pub(crate) fn lock_download(&self, blob: &Digest) -> Result<Option<Lock>> {
        let path = self.lock_path(blob).with_extension("get");
        let file = at(&path, open_empty(&path))?;
        try_lock(&path, file)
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
        let path = self.root.join("index.json");
        let mut json = serde_json::to_value(index).map_err(|e| Error::Io(e.into()))?;
        // Entries that `ImageIndex` can't hold belong to other tools.
        let old = at(&path, found(fs::read(&path)))?.unwrap_or_default();
        let old: serde_json::Value = serde_json::from_slice(&old).unwrap_or_default();
        let old = old["manifests"].as_array().into_iter().flatten();
        let foreign = old.filter(|entry| {
            let digest = entry["digest"].as_str();
            !digest.is_some_and(|digest| digest.starts_with("sha256:"))
        });
        if let Some(entries) = json["manifests"].as_array_mut() {
            entries.extend(foreign.cloned());
        }
        self.replace(&path, json.to_string().as_bytes())
    }

    /// Writes a whole file, so that a crash leaves the old or the new content.
    fn replace(&self, path: &Path, content: &[u8]) -> Result<()> {
        // A process ID isn't enough: containers that share the folder can have
        // the same ones.
        let (new, mut file) = (0..)
            .find_map(|unique| {
                let new = self.own("partial").join(format!("{unique}.tmp"));
                match File::create_new(&new) {
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => None,
                    result => Some(at(&new, result).map(|file| (new, file))),
                }
            })
            .expect("one of all numbers is free")?;
        let written = file.write_all(content).and_then(|()| file.sync_all());
        drop(file);
        let result = at(&new, written).and_then(|()| at(path, fs::rename(&new, path)));
        if result.is_err() {
            let _ = fs::remove_file(&new);
        }
        result
    }

    fn touch(&self, manifest: &Digest) -> Result<()> {
        let path = self.own("used").join(manifest.hex());
        at(
            &path,
            open_empty(&path).and_then(|f| f.set_modified(SystemTime::now())),
        )
    }

    fn last_used(&self, manifest: &Digest) -> Result<Option<SystemTime>> {
        let path = self.own("used").join(manifest.hex());
        let metadata = at(&path, found(fs::metadata(&path)))?;
        metadata.map(|m| at(&path, m.modified())).transpose()
    }

    fn files(&self, folder: &str) -> Result<Vec<(PathBuf, u64)>> {
        let folder = self.root.join(folder);
        let list = || {
            let mut files = Vec::new();
            for entry in fs::read_dir(&folder)? {
                let entry = entry?;
                // Another program can have deleted it since.
                if let Some(metadata) = found(entry.metadata())?.filter(|m| m.is_file()) {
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

/// Whether the entry is an image that was pulled by this name.
fn names(entry: &Descriptor, name: &ImageRef) -> bool {
    entry_name(entry).is_some_and(|other| other.same_image(name))
}

/// Everything an image consists of.
pub(crate) fn blobs(image: &Image) -> impl Iterator<Item = Digest> {
    let layers = image.layers().iter().map(Layer::digest);
    layers.chain([image.digest(), image.manifest().config.digest])
}

/// The digest in the name of a file.
fn blob_of(path: &Path) -> Option<Digest> {
    let name = path.file_name()?.to_str()?;
    format!("sha256:{name}").parse().ok()
}

/// What [`ImageStore::prune`] deleted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Pruned {
    /// How many bytes were freed.
    pub freed: u64,
    /// The images that were removed to get below the size limit.
    pub images: Vec<RemovedImage>,
    /// Files that could not be deleted, for example because another program has
    /// them open. The next prune tries again.
    pub kept: Vec<PathBuf>,
}

impl Pruned {
    fn delete(&mut self, path: &Path, size: u64) {
        match found(fs::remove_file(path)) {
            Ok(Some(())) => self.freed += size,
            Ok(None) => {}
            Err(_) => self.kept.push(path.to_owned()),
        }
    }
}

/// An image that [`ImageStore::prune_to`] removed.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RemovedImage {
    /// The name the image was pulled by.
    pub name: ImageRef,
    /// The platform it was for.
    pub platform: ImagePlatform,
    /// The digest of its manifest.
    pub digest: Digest,
}

/// An image in an [`ImageStore`]. Dereferences to its [`Image`].
///
/// If it comes from a pull or from [`ImageStore::find`], its layers are not
/// pruned while it or one of its [`StoredLayer`]s exists.
#[derive(Clone, Debug)]
pub struct StoredImage {
    name: ImageRef,
    image: Image,
    lease: Arc<Lease>,
}

impl StoredImage {
    /// The name the image was pulled by.
    pub fn name(&self) -> &ImageRef {
        &self.name
    }

    /// The layers, base layer first.
    pub fn layers(&self) -> impl DoubleEndedIterator<Item = StoredLayer> + ExactSizeIterator {
        let layers = self.image.layers();
        layers
            .iter()
            .enumerate()
            .map(move |(i, layer)| StoredLayer {
                again: layers[i + 1..].iter().any(|l| l.digest() == layer.digest()),
                layer: layer.clone(),
                lease: self.lease.clone(),
            })
    }

    /// The bytes on disk of the layers that are stored. Images that share
    /// layers each count them.
    pub fn size(&self) -> Result<u64> {
        let mut layers = HashMap::new();
        for layer in self.layers() {
            if layer.is_stored()? {
                layers.insert(layer.digest(), layer.descriptor().size);
            }
        }
        Ok(layers.values().sum())
    }

    /// When the image was last pulled or found, if that is known.
    pub fn last_used(&self) -> Result<Option<SystemTime>> {
        self.lease.store.last_used(&self.image.digest())
    }
}

impl Deref for StoredImage {
    type Target = Image;

    fn deref(&self) -> &Image {
        &self.image
    }
}

/// A layer of a [`StoredImage`]. Dereferences to its [`Layer`].
#[derive(Clone, Debug)]
pub struct StoredLayer {
    layer: Layer,
    /// A layer further up has the same content.
    again: bool,
    lease: Arc<Lease>,
}

impl StoredLayer {
    /// Opens the layer as the registry sent it, usually a compressed tar. Its
    /// media type tells the compression.
    ///
    /// The content was verified when it was downloaded, and is not verified
    /// again. Fails with [`Error::LayerNotStored`] if the layer was skipped or
    /// deleted.
    pub fn open(&self) -> Result<impl Read + io::Seek + Send + use<>> {
        self.file()
    }

    fn file(&self) -> Result<File> {
        let path = self.path();
        let file = at(&path, found(File::open(&path)))?;
        file.ok_or_else(|| Error::LayerNotStored(self.layer.digest()))
    }

    /// Where the layer is, or would be if it is not stored. Don't change the
    /// file, because other images can share it.
    pub fn path(&self) -> PathBuf {
        self.lease.store.blob_path(&self.layer.digest())
    }

    /// Whether the layer is in the store.
    pub fn is_stored(&self) -> Result<bool> {
        self.lease.store.has(&self.layer.descriptor)
    }

    /// Reads the whole layer to check that the disk still has what was
    /// downloaded. Otherwise it deletes the layer, so that the next pull
    /// downloads it again, and fails with [`Error::DigestMismatch`].
    pub fn verify(&self) -> Result<()> {
        let (path, mut file) = (self.path(), self.file()?);
        let mut hasher = Hasher::new();
        let mut buffer = vec![0; 256 * 1024];
        loop {
            match at(&path, file.read(&mut buffer))? {
                0 => break,
                read => hasher.update(&buffer[..read]),
            }
        }
        let seen = at(&path, file.metadata())?;
        drop(file);
        let (expected, actual) = (self.layer.digest(), hasher.finish());
        if expected == actual {
            return Ok(());
        }
        self.lease.store.discard(&expected, &seen)?;
        Err(Error::DigestMismatch { expected, actual })
    }

    /// Deletes the layer from the store, for example after unpacking it, and
    /// tells whether it did.
    ///
    /// If the image has the same layer again further up, it stays until this is
    /// called for the last one.
    ///
    /// If another program uses the same layer, or another [`StoredImage`] does
    /// that is not a clone of this one, then it stays, for them to delete.
    /// Otherwise every image that has this layer loses it, and downloads it
    /// again on its next pull.
    pub fn delete_download(&self) -> Result<bool> {
        if self.again {
            return Ok(false);
        }
        let (store, digest) = (&self.lease.store, self.layer.digest());
        let _store = lock(&store.own("store.lock"), true)?;
        self.lease.locks().remove(&digest);
        if store.in_use(&digest)? {
            return Ok(false);
        }
        let path = self.path();
        Ok(at(&path, found(fs::remove_file(&path)))?.is_some())
    }
}

impl Deref for StoredLayer {
    type Target = Layer;

    fn deref(&self) -> &Layer {
        &self.layer
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_layer_that_was_repaired_meanwhile_is_not_discarded() {
        let folder = tempfile::tempdir().unwrap();
        let store = ImageStore::open(folder.path()).unwrap();
        let digest = Digest::of(b"good");
        let path = store.blob_path(&digest);
        fs::write(&path, b"evil").unwrap();
        let file = File::options().write(true).open(&path).unwrap();
        file.set_modified(SystemTime::UNIX_EPOCH).unwrap();
        let seen = file.metadata().unwrap();
        fs::write(&path, b"good").unwrap();
        store.discard(&digest, &seen).unwrap();
        assert!(path.exists());
        store
            .discard(&digest, &fs::metadata(&path).unwrap())
            .unwrap();
        assert!(!path.exists());
    }
}
