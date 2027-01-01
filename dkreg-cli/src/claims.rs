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
//! layer that dkreg unpacks gets a folder `dkreg/<chain ID>` next to the layers.
//! It has a file for each image store that uses the layer, which holds the path
//! of the store, and the file `unpacked`, which tells that dkreg and not another
//! program unpacked the layer that is there now.

use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use dkreg::{Digest, Error, Result};
use fs4::FileExt;

const UNPACKED: &str = "unpacked";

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
        // One spelling for every way to write the path. With the ID, a store that
        // is moved or copied gets claims of its own, and so does a new store in
        // the place of an old one.
        let path = at(store, fs::canonicalize(store))?;
        let store = path.to_string_lossy().into_owned();
        let name = format!("{} {store}", id(&path)?);
        Ok(Self {
            folder,
            file: Digest::of(name.as_bytes()).hex(),
            store,
            _lock: file,
        })
    }

    /// Notes that the store uses a layer. Call it before unpacking a layer, so
    /// that a crash can't leave one that nobody feels responsible for. If the
    /// layer is there already, it counts only if dkreg unpacked it.
    pub fn claim(&self, chain_id: &Digest, unpacked: bool) -> Result<()> {
        let folder = self.folder.join(chain_id.hex());
        if unpacked && !self.ours(chain_id)? {
            return Ok(());
        }
        at(&folder, fs::create_dir_all(&folder))?;
        let path = folder.join(&self.file);
        at(&path, fs::write(&path, &self.store))
    }

    /// When the description of the layer was written, which tells the layer that
    /// dkreg unpacked from one that another program unpacked later.
    fn stamp(&self, chain_id: &Digest) -> Option<String> {
        let description = self
            .folder
            .parent()?
            .join(format!("{}.json", chain_id.hex()));
        Some(format!(
            "{:?}",
            fs::metadata(description).ok()?.modified().ok()?
        ))
    }

    /// Notes that dkreg has unpacked a layer that this store has a claim on. A
    /// crash before this only leaves a layer that is never deleted.
    pub fn unpacked(&self, chain_id: &Digest) -> Result<()> {
        let path = self.folder.join(chain_id.hex()).join(UNPACKED);
        at(
            &path,
            fs::write(&path, self.stamp(chain_id).unwrap_or_default()),
        )
    }

    /// Whether dkreg unpacked the layer that is there now.
    pub fn ours(&self, chain_id: &Digest) -> Result<bool> {
        let path = self.folder.join(chain_id.hex()).join(UNPACKED);
        match fs::read_to_string(&path) {
            Ok(stamp) => Ok(Some(stamp) == self.stamp(chain_id)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => at(&path, Err(e)),
        }
    }

    /// Whether an unpacked layer or a part of one is there.
    pub fn has_files(&self, chain_id: &Digest) -> Result<bool> {
        let folder = self.folder.with_file_name(chain_id.hex());
        at(&folder, folder.try_exists())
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

    /// The path of another store that uses the layer too.
    pub fn shared(&self, chain_id: &Digest) -> Result<Option<String>> {
        let folder = self.folder.join(chain_id.hex());
        for entry in at(&folder, fs::read_dir(&folder))? {
            let entry = at(&folder, entry)?;
            let name = entry.file_name();
            if name != *self.file && name != *UNPACKED {
                let store = fs::read(entry.path()).unwrap_or_default();
                return Ok(Some(String::from_utf8_lossy(&store).into_owned()));
            }
        }
        Ok(None)
    }

    /// Gives up the store's claim.
    pub fn release(&self, chain_id: &Digest) -> Result<()> {
        let folder = self.folder.join(chain_id.hex());
        let path = folder.join(&self.file);
        at(&path, fs::remove_file(&path))?;
        if self.shared(chain_id)?.is_none() {
            let _ = fs::remove_file(folder.join(UNPACKED));
        }
        // Fails if another store has a claim, which is as it should be.
        let _ = fs::remove_dir(&folder);
        Ok(())
    }
}

/// A number of its own for every store.
fn id(store: &Path) -> Result<String> {
    let path = store.join("dkreg").join("id");
    let mut options = File::options();
    let options = options.create(true).read(true).write(true).truncate(false);
    let mut file = at(&path, options.open(&path))?;
    at(&path, FileExt::lock(&file))?;
    let mut id = String::new();
    at(&path, file.read_to_string(&mut id))?;
    if id.is_empty() {
        use std::hash::{BuildHasher, RandomState};
        // Seeded by the system's source of random numbers.
        let random = || RandomState::new().hash_one(std::time::SystemTime::now());
        id = format!("{:016x}{:016x}", random(), random());
        at(&path, file.write_all(id.as_bytes()))?;
    }
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stores_share_layers() {
        let folder = tempfile::tempdir().unwrap();
        let path = |name: &str| {
            let path = folder.path().join(name);
            fs::create_dir_all(path.join("dkreg")).unwrap();
            path
        };
        let (layers, a, b) = (path("layers"), path("a"), path("b"));
        let [ours, theirs, both] = [&b"1"[..], b"2", b"3"].map(Digest::of);
        let unpack = |layer: &Digest| {
            fs::write(layers.join(format!("{}.json", layer.hex())), "").unwrap();
        };
        unpack(&theirs);
        {
            // Two can unpack at the same time.
            let a = Claims::to_extract(&layers, &a).unwrap();
            let b = Claims::to_extract(&layers, &b).unwrap();
            a.claim(&ours, false).unwrap();
            a.claim(&theirs, true).unwrap();
            a.claim(&both, false).unwrap();
            for layer in [&ours, &both] {
                unpack(layer);
                a.unpacked(layer).unwrap();
            }
            b.claim(&both, true).unwrap();
        }
        let claims = Claims::to_prune(&layers, &a.join("../a")).unwrap();
        let mut list = claims.list().unwrap();
        list.sort();
        let mut expected = [ours, both];
        expected.sort();
        assert_eq!(list, expected, "not what another program unpacked");
        assert!(claims.shared(&ours).unwrap().is_none());
        let other = claims.shared(&both).unwrap().unwrap();
        assert_eq!(Path::new(&other), fs::canonicalize(&b).unwrap());
        claims.release(&both).unwrap();
        claims.release(&ours).unwrap();
        assert!(claims.list().unwrap().is_empty());
        drop(claims);
        let claims = Claims::to_prune(&layers, &b).unwrap();
        assert_eq!(claims.list().unwrap(), [both]);
        assert!(claims.shared(&both).unwrap().is_none());
        assert!(claims.ours(&both).unwrap());
    }

    #[test]
    fn a_layer_that_another_program_unpacked_is_not_ours() {
        let folder = tempfile::tempdir().unwrap();
        fs::create_dir(folder.path().join("dkreg")).unwrap();
        let claims = Claims::to_extract(folder.path(), folder.path()).unwrap();
        let layer = Digest::of(b"1");
        let description = folder.path().join(format!("{}.json", layer.hex()));
        assert!(!claims.has_files(&layer).unwrap());
        fs::create_dir(folder.path().join(layer.hex())).unwrap();
        assert!(claims.has_files(&layer).unwrap());
        // We wanted to unpack it, but failed, and then the other one did it.
        claims.claim(&layer, false).unwrap();
        fs::write(&description, "").unwrap();
        assert!(!claims.ours(&layer).unwrap());
        // We did unpack it. It was deleted, and the other one did it again.
        claims.unpacked(&layer).unwrap();
        assert!(claims.ours(&layer).unwrap());
        let file = File::options().write(true).open(&description).unwrap();
        file.set_modified(std::time::SystemTime::UNIX_EPOCH)
            .unwrap();
        assert!(!claims.ours(&layer).unwrap());
    }

    #[test]
    fn a_new_store_in_an_old_place_has_no_claims() {
        let folder = tempfile::tempdir().unwrap();
        let (layers, store) = (folder.path().join("l"), folder.path().join("s"));
        let claims = || {
            fs::create_dir_all(store.join("dkreg")).unwrap();
            Claims::to_extract(&layers, &store).unwrap()
        };
        claims().claim(&Digest::of(b"1"), false).unwrap();
        assert_eq!(claims().list().unwrap().len(), 1);
        fs::rename(&store, folder.path().join("moved")).unwrap();
        assert!(claims().list().unwrap().is_empty());
    }
}
