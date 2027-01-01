// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Unpacks Windows layers through hcs-rs.

use std::{
    collections::HashSet,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

use dkreg::{Digest, Error, ImageStore, Layer, Pull, Result, StoredImage};
use hcs_rs::layers::{LayerStore, StoredLayer, layer_id};
use serde_json::json;
use winerror_rs::HResult;

use crate::{
    claims::Claims,
    describe, other,
    output::{Progress, clean, note},
    size::human,
};

const ERROR_BUSY: u32 = 170;

/// Turns an error from hcs-rs into one of ours, with what it was about.
fn failed(what: &str) -> impl Fn(winerror_rs::Error) -> Error {
    // The alternate form has the details, such as which file it was.
    move |error| other(format!("{what}: {error:#}"))
}

pub fn open(folder: &Path) -> Result<LayerStore> {
    LayerStore::open(folder).map_err(failed("opening the folder of unpacked layers"))
}

/// An image whose layers are all unpacked.
pub struct Extracted {
    pub image: StoredImage,
    /// Base layer first, like the image's layers.
    pub layers: Vec<StoredLayer>,
}

/// hcs-rs reads plain and gzipped tars.
fn check_compression(layer: &Layer) -> Result<()> {
    let kind = &layer.descriptor().media_type;
    if kind.ends_with("zstd") {
        let layer = &layer.digest().hex()[..12];
        return Err(other(format!(
            "layer {layer} is compressed with zstd, which can't be unpacked"
        )));
    }
    Ok(())
}

/// Downloads the layers of an image that are not unpacked yet.
pub fn pull(pull: Pull<'_>, images: &ImageStore, unpacked: &LayerStore) -> Result<StoredImage> {
    let (progress, unsupported) = (Progress::new(), AtomicBool::new(false));
    let image = pull
        .skip_layers(|layer| {
            // Nothing is worth downloading if one layer can't be unpacked.
            if check_compression(layer).is_err() {
                unsupported.store(true, Ordering::Relaxed);
            }
            // An error here shows up again when the layer is unpacked.
            unsupported.load(Ordering::Relaxed)
                || matches!(unpacked.get(&layer.chain_id().to_string()), Ok(Some(_)))
        })
        .progress(|layer, state| progress.update(layer, state))
        .to(images);
    progress.finish();
    image
}

/// Unpacks the layers that are not unpacked yet.
pub fn unpack(
    image: StoredImage,
    unpacked: &LayerStore,
    claims: &Claims,
    delete_downloads: bool,
) -> Result<Extracted> {
    image
        .layers()
        .try_for_each(|layer| check_compression(&layer))?;
    let mut layers: Vec<StoredLayer> = Vec::new();
    for layer in image.layers() {
        let short = &layer.digest().hex()[..12];
        let what = format!("unpacking layer {short}");
        let chain_id = layer.chain_id();
        let found = unpacked.get(&chain_id.to_string()).map_err(failed(&what))?;
        claims.claim(&chain_id, found.is_some())?;
        let done = match found {
            Some(done) => {
                note(format_args!("{short} already unpacked"));
                done
            }
            None => {
                let archive = layer.open()?;
                let size = human(layer.descriptor().size);
                note(format_args!("{short} {size} unpacking"));
                let diff_id = layer.diff_id().to_string();
                match unpacked.import(&diff_id, layers.last(), archive) {
                    Ok(done) => done,
                    Err(error) => {
                        // This deletes it, so that it doesn't fail forever.
                        if let Err(Error::DigestMismatch { .. }) = layer.verify() {
                            return Err(other(format!(
                                "the download of layer {short} was damaged and is deleted now; \
                                 run the command again"
                            )));
                        }
                        return Err(failed(&what)(error));
                    }
                }
            }
        };
        layers.push(done);
    }
    // Only now, because an image can have the same layer twice.
    if delete_downloads {
        for layer in image.layers() {
            layer.delete_download()?;
        }
    }
    Ok(Extracted { image, layers })
}

impl Extracted {
    pub fn text(&self) -> String {
        let (name, platform) = (self.image.name(), clean(self.image.platform()));
        let mut text = format!("{name}\n{platform}\n");
        for layer in &self.layers {
            text += &format!("{}\n", layer.path().display());
        }
        text
    }

    /// Like `describe`, with the folder and HCS ID of each layer.
    pub fn json(&self) -> Result<serde_json::Value> {
        let mut image = describe(&self.image)?;
        for (index, layer) in self.layers.iter().enumerate() {
            let folder = layer.path();
            let id = layer_id(&folder).map_err(failed("identifying a layer"))?;
            image["layers"][index]["folder"] = json!(folder.to_string_lossy());
            image["layers"][index]["id"] = json!(id.to_string());
        }
        Ok(image)
    }
}

/// Deletes the unpacked layers that no image in the store uses, if `dkreg`
/// unpacked them and no other store uses them. Returns what to tell the user,
/// and how many layers could not be deleted.
pub fn prune(
    images: &ImageStore,
    unpacked: &LayerStore,
    claims: &Claims,
) -> Result<(String, usize)> {
    let damaged = images.damaged_images()?;
    if let Some(image) = damaged.first() {
        return Err(other(format!(
            "{image} is damaged, so it is unknown which unpacked layers it uses; \
             pull it again, or remove it with `dkreg rm`"
        )));
    }
    let images = images.images()?;
    let used: HashSet<Digest> = images
        .iter()
        .flat_map(|image| image.layers().map(|layer| layer.chain_id()))
        .collect();

    let (mut text, mut failures) = (String::new(), 0);
    let mut unused = Vec::new();
    for chain_id in claims.list()? {
        if used.contains(&chain_id) {
            continue;
        }
        match unpacked.get(&chain_id.to_string()) {
            _ if claims.shared(&chain_id)? => claims.release(&chain_id)?,
            Ok(Some(layer)) => unused.push((chain_id, layer)),
            // Unpacking it failed, or another program deleted it.
            Ok(None) => claims.release(&chain_id)?,
            Err(error) => {
                failures += 1;
                note(format_args!("kept layer {chain_id}: {error:#}"));
            }
        }
    }
    // A layer can only go after the layers on top of it, which have more layers
    // below them.
    unused.sort_by_key(|(_, layer)| std::cmp::Reverse(layer.paths().len()));
    for (chain_id, layer) in unused {
        let path = layer.path();
        let path = path.display();
        match unpacked.remove(&layer) {
            Ok(()) => {
                claims.release(&chain_id)?;
                text += &format!("removed {path}\n");
            }
            Err(error) if error.code() == HResult::from_win32(ERROR_BUSY) => {
                note(format_args!("kept {path}: another layer is on top of it"));
            }
            Err(error) => {
                failures += 1;
                note(format_args!("kept {path}: {error:#}"));
            }
        }
    }
    Ok((text, failures))
}
