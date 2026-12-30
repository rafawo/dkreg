// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

use std::{
    fmt, fs,
    fs::File,
    io::{self, Read, Write},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

use crate::{
    Client, Descriptor, Error, Hasher, ImageRef, ImageStore, Layer, Platform, Result, StoredImage,
};

/// What is happening to a layer during a [`Pull`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LayerProgress {
    /// The layer was already in the store.
    AlreadyStored,
    /// [`Pull::skip_layers`] asked not to download the layer.
    Skipped,
    /// This many bytes are on disk, out of the size in the layer's descriptor.
    Downloading(u64),
    /// The layer is complete and verified.
    Done,
}

type Skip<'a> = Box<dyn Fn(&Layer) -> bool + Sync + 'a>;
type Report<'a> = Box<dyn Fn(&Layer, LayerProgress) + Sync + 'a>;

/// A download into an [`ImageStore`], started by [`Client::pull`].
#[must_use = "a pull starts when `to` is called"]
pub struct Pull<'a> {
    client: &'a Client,
    name: &'a ImageRef,
    platform: Platform,
    skip: Skip<'a>,
    report: Report<'a>,
    parallel: usize,
}

impl Client {
    /// Downloads an image into a store.
    ///
    /// The registry is always asked what the name currently means. Everything
    /// that is in the store already is not downloaded again.
    ///
    /// ```no_run
    /// use dkreg::{Client, ImageStore, Platform};
    ///
    /// let store = ImageStore::open_default()?;
    /// let name = "mcr.microsoft.com/windows/nanoserver:ltsc2025".parse()?;
    /// let image = Client::new()?
    ///     .pull(&name)
    ///     .platform(Platform::windows_amd64().build(26100))
    ///     .to(&store)?;
    /// for layer in image.layers() { // base layer first
    ///     let tar_gz = layer.open()?;
    ///     // Unpack it, and check the result against layer.diff_id().
    /// #   drop(tar_gz);
    /// }
    /// # Ok::<(), dkreg::Error>(())
    /// ```
    pub fn pull<'a>(&'a self, name: &'a ImageRef) -> Pull<'a> {
        Pull {
            client: self,
            name,
            platform: Platform::host(),
            skip: Box::new(|_| false),
            report: Box::new(|_, _| ()),
            parallel: 3,
        }
    }
}

impl<'a> Pull<'a> {
    /// The platform to pull the image for. [`Platform::host`] by default.
    pub fn platform(mut self, platform: Platform) -> Self {
        self.platform = platform;
        self
    }

    /// Doesn't download the layers for which `skip` returns true, for example
    /// because a layer with the same [`Layer::chain_id`] is unpacked already.
    pub fn skip_layers(mut self, skip: impl Fn(&Layer) -> bool + Sync + 'a) -> Self {
        self.skip = Box::new(skip);
        self
    }

    /// Calls `report` as layers make progress, from several threads.
    pub fn progress(mut self, report: impl Fn(&Layer, LayerProgress) + Sync + 'a) -> Self {
        self.report = Box::new(report);
        self
    }

    /// How many layers to download at the same time. 3 by default.
    pub fn parallel(mut self, layers: usize) -> Self {
        self.parallel = layers.max(1);
        self
    }

    /// Downloads what `store` doesn't have yet, and lists the image there once
    /// it is complete.
    ///
    /// If this fails or the program stops, the next pull of the same layers
    /// continues where this one ended.
    pub fn to(self, store: &ImageStore) -> Result<StoredImage> {
        let _blobs = store.lock_blobs()?;
        let (raw, image) = self
            .client
            .resolve_with(self.name, &self.platform, Some(store))?;

        let layers = image.layers();
        let next = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let failure = Mutex::new(None);
        std::thread::scope(|scope| {
            for _ in 0..self.parallel.min(layers.len()) {
                scope.spawn(|| {
                    while !stop.load(Ordering::Relaxed) {
                        let Some(layer) = layers.get(next.fetch_add(1, Ordering::Relaxed)) else {
                            break;
                        };
                        if let Err(error) = self.layer(layer, store, &stop) {
                            stop.store(true, Ordering::Relaxed);
                            // Keep the first error, which stopped the others.
                            let mut failure = failure.lock().unwrap_or_else(|e| e.into_inner());
                            failure.get_or_insert(error);
                        }
                    }
                });
            }
        });
        if let Some(error) = failure.into_inner().unwrap_or_else(|e| e.into_inner()) {
            return Err(error);
        }
        store.add(self.name, &raw, image)
    }

    fn layer(&self, layer: &Layer, store: &ImageStore, stop: &AtomicBool) -> Result<()> {
        if (self.skip)(layer) {
            (self.report)(layer, LayerProgress::Skipped);
            return Ok(());
        }
        let progress = |bytes| {
            (self.report)(layer, LayerProgress::Downloading(bytes));
            !stop.load(Ordering::Relaxed)
        };
        let downloaded = download(self.client, self.name, layer.descriptor(), store, &progress)?;
        (self.report)(
            layer,
            if downloaded {
                LayerProgress::Done
            } else {
                LayerProgress::AlreadyStored
            },
        );
        Ok(())
    }
}

impl fmt::Debug for Pull<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pull")
            .field("name", self.name)
            .field("platform", &self.platform)
            .finish_non_exhaustive()
    }
}

/// Puts a blob in the store and tells whether it had to be downloaded.
/// `progress` returns false to give up.
pub(crate) fn download(
    client: &Client,
    name: &ImageRef,
    blob: &Descriptor,
    store: &ImageStore,
    progress: &dyn Fn(u64) -> bool,
) -> Result<bool> {
    if store.has(blob)? {
        return Ok(false);
    }
    // Wait for anyone who is downloading it, and then look again.
    let _lock = store.lock_blob(&blob.digest)?;
    if store.has(blob)? {
        return Ok(false);
    }
    let resumed = fs::metadata(store.partial_path(&blob.digest)).is_ok_and(|m| m.len() > 0);
    match fetch(client, name, blob, store, progress) {
        // The leftover of an earlier download may be what is wrong.
        Err(Error::DigestMismatch { .. }) if resumed => {
            fetch(client, name, blob, store, progress)?;
        }
        result => result?,
    }
    Ok(true)
}

fn fetch(
    client: &Client,
    name: &ImageRef,
    blob: &Descriptor,
    store: &ImageStore,
    progress: &dyn Fn(u64) -> bool,
) -> Result<()> {
    let path = store.partial_path(&blob.digest);
    let mut file = File::options()
        .create(true)
        .read(true)
        // Not `append`, which on Windows gives no right to shorten the file.
        .write(true)
        .truncate(false)
        .open(&path)?;
    if file.metadata()?.len() > blob.size {
        file.set_len(0)?;
    }
    let mut buffer = vec![0; 256 * 1024];
    let mut hasher = Hasher::new();
    let mut size = 0;
    // Hash what is there, which also moves to the end to continue writing.
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size += read as u64;
    }

    let result = (|| {
        let mut reader = client.open_blob_at(name, blob, size, hasher)?;
        loop {
            if !progress(size) {
                return Err(Error::Io(io::ErrorKind::Interrupted.into()));
            }
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                return Ok(());
            }
            file.write_all(&buffer[..read])?;
            size += read as u64;
        }
    })();
    if let Err(error) = result {
        drop(file);
        if matches!(error, Error::DigestMismatch { .. }) {
            fs::remove_file(&path)?;
        }
        return Err(error);
    }
    file.sync_all()?;
    drop(file);
    fs::rename(&path, store.blob_path(&blob.digest))?;
    Ok(())
}
