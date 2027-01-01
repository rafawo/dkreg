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
    io::{Read, Write},
    panic::{AssertUnwindSafe, catch_unwind, resume_unwind},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use crate::{
    Client, Descriptor, Error, Hasher, ImageRef, ImageStore, Layer, Platform, Result, StoredImage,
    store::{Lease, at, blobs},
};

/// What is happening to a layer during a [`Pull`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LayerProgress {
    /// The layer is going to be looked at. Every layer that is not skipped
    /// reports this before any download starts.
    Queued,
    /// The layer was already in the store.
    AlreadyStored,
    /// [`Pull::skip_layers`] asked not to download the layer.
    Skipped,
    /// Another pull, maybe of another program, is downloading the layer.
    Waiting,
    /// This many bytes are on disk, out of the size in the layer's descriptor.
    Downloading(u64),
    /// The layer is complete and verified.
    Done,
}

type Skip<'a> = Box<dyn Fn(&Layer) -> bool + Send + Sync + 'a>;
type Report<'a> = Box<dyn Fn(&Layer, LayerProgress) + Send + Sync + 'a>;

/// A download into an [`ImageStore`], started by [`Client::pull`].
#[must_use = "a pull starts when `to` is called"]
pub struct Pull<'a> {
    client: &'a Client,
    name: &'a ImageRef,
    platform: Platform,
    skip: Skip<'a>,
    report: Report<'a>,
    parallel: usize,
    cancelled: Option<Arc<AtomicBool>>,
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
            cancelled: None,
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
    pub fn skip_layers(mut self, skip: impl Fn(&Layer) -> bool + Send + Sync + 'a) -> Self {
        self.skip = Box::new(skip);
        self
    }

    /// Calls `report` as layers make progress, from several threads.
    pub fn progress(mut self, report: impl Fn(&Layer, LayerProgress) + Send + Sync + 'a) -> Self {
        self.report = Box::new(report);
        self
    }

    /// How many layers to download at the same time. 3 by default.
    pub fn parallel(mut self, layers: usize) -> Self {
        self.parallel = layers.max(1);
        self
    }

    /// Gives up with [`Error::Cancelled`] soon after `flag` becomes true. What
    /// was downloaded by then is kept for the next pull.
    pub fn cancel_on(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancelled = Some(flag);
        self
    }

    /// Downloads what `store` doesn't have yet, and lists the image there once
    /// it is complete.
    ///
    /// If this fails or the program stops, the next pull of the same layers
    /// continues where this one ended.
    pub fn to(self, store: &ImageStore) -> Result<StoredImage> {
        let client = self.client.stoppable(self.cancelled.clone());
        let lease = Lease::new(store);
        let (raw, image) = client.resolve_with(self.name, &self.platform, Some(&lease))?;
        lease.hold(blobs(&image))?;

        let mut layers = Vec::new();
        for layer in image.layers() {
            if (self.skip)(layer) {
                (self.report)(layer, LayerProgress::Skipped);
            } else {
                (self.report)(layer, LayerProgress::Queued);
                layers.push(layer);
            }
        }
        let next = AtomicUsize::new(0);
        // The first error, or the panic of a callback.
        let failure = Mutex::new(None);
        std::thread::scope(|scope| {
            for _ in 0..self.parallel.min(layers.len()) {
                scope.spawn(|| {
                    while !client.stop.is_set() {
                        let Some(layer) = layers.get(next.fetch_add(1, Ordering::Relaxed)) else {
                            break;
                        };
                        let layer = || self.layer(&client, layer, &lease);
                        let result = catch_unwind(AssertUnwindSafe(layer));
                        if !matches!(result, Ok(Ok(()))) {
                            let mut failure = failure.lock().unwrap_or_else(|e| e.into_inner());
                            failure.get_or_insert(result);
                            // Only now, as it makes the other downloads fail.
                            client.stop.set();
                        }
                    }
                });
            }
        });
        match failure.into_inner().unwrap_or_else(|e| e.into_inner()) {
            Some(Ok(result)) => result?,
            Some(Err(panic)) => resume_unwind(panic),
            None => client.stop.check()?,
        }
        store.add(self.name, &self.platform, &raw, image, lease)
    }

    fn layer(&self, client: &Client, layer: &Layer, lease: &Lease) -> Result<()> {
        let report = |progress| (self.report)(layer, progress);
        let downloaded = download(client, self.name, layer.descriptor(), lease, &report)?;
        report(if downloaded {
            LayerProgress::Done
        } else {
            LayerProgress::AlreadyStored
        });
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

/// Puts a blob in the store, which `lease` must hold, and tells whether it had
/// to be downloaded.
pub(crate) fn download(
    client: &Client,
    name: &ImageRef,
    blob: &Descriptor,
    lease: &Lease,
    report: &dyn Fn(LayerProgress),
) -> Result<bool> {
    let store = &lease.store;
    let mut waiting = false;
    let _lock = loop {
        if store.has(blob)? {
            return Ok(false);
        }
        if let Some(lock) = store.lock_download(&blob.digest)? {
            break lock;
        }
        if !waiting {
            report(LayerProgress::Waiting);
            waiting = true;
        }
        client.stop.sleep(Duration::from_millis(50))?;
    };
    // It may have arrived just before we got the lock.
    if store.has(blob)? {
        return Ok(false);
    }
    let path = store.partial_path(&blob.digest);
    let resumed = fs::metadata(&path).is_ok_and(|m| m.len() > 0);
    match fetch(client, name, blob, store, report) {
        // The leftover of an earlier download may be what is wrong.
        Err(Error::DigestMismatch { .. } | Error::InvalidResponse(_)) if resumed => {
            fetch(client, name, blob, store, report)?;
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
    report: &dyn Fn(LayerProgress),
) -> Result<()> {
    let path = store.partial_path(&blob.digest);
    let file = File::options()
        .create(true)
        .read(true)
        // Not `append`, which on Windows gives no right to shorten the file.
        .write(true)
        .truncate(false)
        .open(&path);
    let mut file = at(&path, file)?;
    if at(&path, file.metadata())?.len() > blob.size {
        at(&path, file.set_len(0))?;
    }
    let mut buffer = vec![0; 256 * 1024];
    let mut hasher = Hasher::new();
    let mut size = 0;
    // Hash what is there, which also moves to the end to continue writing.
    loop {
        client.stop.check()?;
        let read = at(&path, file.read(&mut buffer))?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
        size += read as u64;
    }

    let result = (|| {
        report(LayerProgress::Downloading(size));
        let mut reader = client.open_blob_at(name, blob, size, hasher)?;
        loop {
            let read = reader.read(&mut buffer)?;
            if read == 0 {
                return Ok(());
            }
            at(&path, file.write_all(&buffer[..read]))?;
            size += read as u64;
            report(LayerProgress::Downloading(size));
            client.stop.check()?;
        }
    })();
    if let Err(error) = result {
        drop(file);
        if matches!(
            error,
            Error::DigestMismatch { .. } | Error::InvalidResponse(_)
        ) {
            at(&path, fs::remove_file(&path))?;
        }
        return Err(error);
    }
    at(&path, file.sync_all())?;
    drop(file);
    at(&path, fs::rename(&path, store.blob_path(&blob.digest)))
}
