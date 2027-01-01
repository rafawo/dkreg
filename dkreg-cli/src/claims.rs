// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Remembers which unpacked layers dkreg made, and for which image stores.
//!
//! Other programs can keep layers in the same folder, and so can `dkreg` with
//! another image store. `dkreg prune --extracted` must not delete theirs. A
//! layer that dkreg unpacks gets a folder `dkreg/<chain ID>` next to the layers,
//! with a file for each image store that uses it.

use std::{
    fs::{self, File},
    io,
    path::{Path, PathBuf},
};

use dkreg::{Digest, Error, Result};
use fs4::FileExt;

fn at<T>(path: &Path, result: io::Result<T>) -> Result<T> {
    result.map_err(|e| Error::Io(io::Error::new(e.kind(), format!("{}: {e}", path.display()))))
}

/// The claims of one image store on the layers in a folder.
///
/// While it exists, no other program can prune the folder, or even use it if
/// this one is going to prune.
pub struct Claims {
    folder: PathBuf,
    /// The name of this store's file, and its content.
    file: String,
    store: String,
    _lock: File,
}

impl Claims {
    /// For unpacking layers. Waits for a running prune.
    pub fn to_extract(layers: &Path, store: &Path) -> Result<Self> {
        Self::open(layers, store, FileExt::lock_shared)
    }

    /// For deleting layers. Waits for everyone who is unpacking.
    pub fn to_prune(layers: &Path, store: &Path) -> Result<Self> {
        Self::open(layers, store, FileExt::lock)
    }

    fn open(layers: &Path, store: &Path, lock: fn(&File) -> io::Result<()>) -> Result<Self> {
        let folder = layers.join("dkreg");
        at(&folder, fs::create_dir_all(&folder))?;
        let path = folder.join("lock");
        let mut options = File::options();
        let options = options.create(true).read(true).write(true).truncate(false);
        let file = at(&path, options.open(&path))?;
        at(&path, lock(&file))?;
        // One spelling for every way to write the path.
        let store = at(store, fs::canonicalize(store))?;
        let store = store.to_string_lossy().into_owned();
        Ok(Self {
            folder,
            file: Digest::of(store.as_bytes()).hex(),
            store,
            _lock: file,
        })
    }

    /// Notes that the store uses a layer. Call it before unpacking a layer, so
    /// that a crash can't leave one that nobody feels responsible for. If the
    /// layer is there already, it counts only if dkreg unpacked it.
    pub fn claim(&self, chain_id: &Digest, unpacked: bool) -> Result<()> {
        let folder = self.folder.join(chain_id.hex());
        if unpacked && !at(&folder, folder.try_exists())? {
            return Ok(());
        }
        at(&folder, fs::create_dir_all(&folder))?;
        let path = folder.join(&self.file);
        at(&path, fs::write(&path, &self.store))
    }

    /// The layers this store has a claim on.
    pub fn list(&self) -> Result<Vec<Digest>> {
        let mut layers = Vec::new();
        for entry in at(&self.folder, fs::read_dir(&self.folder))? {
            let path = at(&self.folder, entry)?.path();
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if let Ok(chain_id) = format!("sha256:{name}").parse() {
                let ours = path.join(&self.file);
                if at(&ours, ours.try_exists())? {
                    layers.push(chain_id);
                }
            }
        }
        Ok(layers)
    }

    /// Whether another store uses the layer too.
    pub fn shared(&self, chain_id: &Digest) -> Result<bool> {
        let folder = self.folder.join(chain_id.hex());
        for entry in at(&folder, fs::read_dir(&folder))? {
            if at(&folder, entry)?.file_name() != *self.file {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Gives up the store's claim.
    pub fn release(&self, chain_id: &Digest) -> Result<()> {
        let folder = self.folder.join(chain_id.hex());
        let path = folder.join(&self.file);
        at(&path, fs::remove_file(&path))?;
        // Fails if another store has a claim, which is as it should be.
        let _ = fs::remove_dir(&folder);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_share_layers() {
        let folder = tempfile::tempdir().unwrap();
        let path = |name: &str| {
            let path = folder.path().join(name);
            fs::create_dir_all(&path).unwrap();
            path
        };
        let (layers, a, b) = (path("layers"), path("a"), path("b"));
        let [ours, theirs, both] = [&b"1"[..], b"2", b"3"].map(Digest::of);
        {
            // Two can unpack at the same time.
            let a = Claims::to_extract(&layers, &a).unwrap();
            let b = Claims::to_extract(&layers, &b).unwrap();
            a.claim(&ours, false).unwrap();
            a.claim(&theirs, true).unwrap();
            a.claim(&both, false).unwrap();
            b.claim(&both, true).unwrap();
        }
        let claims = Claims::to_prune(&layers, &a.join("../a")).unwrap();
        let mut list = claims.list().unwrap();
        list.sort();
        let mut expected = [ours, both];
        expected.sort();
        assert_eq!(list, expected, "not what another program unpacked");
        assert!(!claims.shared(&ours).unwrap() && claims.shared(&both).unwrap());
        claims.release(&both).unwrap();
        claims.release(&ours).unwrap();
        assert!(claims.list().unwrap().is_empty());
        drop(claims);
        let claims = Claims::to_prune(&layers, &b).unwrap();
        assert_eq!(claims.list().unwrap(), [both]);
        assert!(!claims.shared(&both).unwrap());
    }
}
