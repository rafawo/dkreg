// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Unpacks Windows layers through hcs-rs.

use std::{collections::HashSet, io, path::Path};

use dkreg::{Client, Error, ImageRef, ImageStore, Platform, Result, StoredImage};
use hcs_rs::layers::{LayerStore, StoredLayer, layer_id};
use serde_json::json;

use crate::{
    describe,
    output::{Progress, note, print},
    size::human,
};

/// Turns an error from hcs-rs into one of ours, with what it was about.
fn failed(what: &str) -> impl Fn(winerror_rs::Error) -> Error {
    // The alternate form has the details, such as which file it was.
    move |error| Error::Io(io::Error::other(format!("{what}: {error:#}")))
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

/// Downloads and unpacks the layers of an image that are not unpacked yet.
pub fn extract(
    client: &Client,
    name: &ImageRef,
    platform: Platform,
    images: &ImageStore,
    unpacked: &LayerStore,
    delete_downloads: bool,
) -> Result<Extracted> {
    let progress = Progress::new();
    let image = client
        .pull(name)
        .platform(platform)
        // An error here shows up again when the layer is unpacked.
        .skip_layers(|layer| matches!(unpacked.get(&layer.chain_id().to_string()), Ok(Some(_))))
        .progress(|layer, state| progress.update(layer, state))
        .to(images);
    progress.finish();
    let image = image?;

    let mut layers: Vec<StoredLayer> = Vec::new();
    for layer in image.layers() {
        let short = &layer.digest().hex()[..12];
        let what = format!("unpacking layer {short}");
        let chain_id = layer.chain_id().to_string();
        let done = match unpacked.get(&chain_id).map_err(failed(&what))? {
            Some(done) => {
                note(format_args!("{short} already unpacked"));
                done
            }
            None => {
                let archive = layer.open()?;
                let size = human(layer.descriptor().size);
                note(format_args!("{short} {size} unpacking"));
                unpacked
                    .import(&layer.diff_id().to_string(), layers.last(), archive)
                    .map_err(failed(&what))?
            }
        };
        if delete_downloads {
            layer.delete_download()?;
        }
        layers.push(done);
    }
    Ok(Extracted { image, layers })
}

impl Extracted {
    pub fn print(&self) -> Result<()> {
        print(format_args!(
            "{}\n{}\n",
            self.image.name(),
            self.image.config().platform
        ))?;
        self.layers
            .iter()
            .try_for_each(|layer| print(format_args!("{}\n", layer.path().display())))
    }

    /// Like `describe`, with the folder and HCS ID of each layer.
    pub fn json(&self) -> Result<serde_json::Value> {
        let mut image = describe(&self.image)?;
        for (index, layer) in self.layers.iter().enumerate() {
            let folder = layer.path();
            let id = layer_id(&folder).map_err(failed("identifying a layer"))?;
            image["layers"][index]["folder"] = json!(folder);
            image["layers"][index]["id"] = json!(id.to_string());
        }
        Ok(image)
    }
}

/// Deletes the unpacked layers that no image in the store uses.
pub fn prune(images: &ImageStore, unpacked: &LayerStore) -> Result<()> {
    let what = "deleting unpacked layers";
    let images = images.images()?;
    let used: HashSet<String> = images
        .iter()
        .flat_map(|image| image.layers().map(|layer| layer.chain_id().to_string()))
        .collect();
    let mut left = unpacked.list().map_err(failed(what))?;
    // A layer can only go after the layers on top of it, which have more
    // layers below them.
    left.sort_by_key(|layer| std::cmp::Reverse(layer.paths().len()));
    for layer in left {
        if !used.contains(layer.chain_id()) {
            unpacked.remove(&layer).map_err(failed(what))?;
            print(format_args!("removed {}\n", layer.path().display()))?;
        }
    }
    Ok(())
}
