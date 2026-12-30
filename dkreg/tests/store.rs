// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Pulling into a store from a fake registry, and cleaning it up.

mod fake;

use std::{
    io::Read,
    path::Path,
    sync::{Barrier, Mutex},
    time::Duration,
};

use dkreg::{Digest, Error, ImageStore, LayerProgress, Platform, StoredImage, media_type};
use fake::Fake;
use serde_json::json;

const VERSION: &str = "10.0.26100.1";

struct Setup {
    fake: Fake,
    store: ImageStore,
    folder: tempfile::TempDir,
}

fn setup() -> Setup {
    let folder = tempfile::tempdir().unwrap();
    Setup {
        fake: Fake::start(),
        store: ImageStore::open(folder.path()).unwrap(),
        folder,
    }
}

impl Setup {
    fn pull(&self, name: &str) -> dkreg::Result<StoredImage> {
        self.fake
            .client()
            .pull(&self.fake.name(name))
            .platform(Platform::windows_amd64())
            .to(&self.store)
    }

    /// How often the storage host was asked for this content.
    fn downloads(&self, content: &[u8]) -> usize {
        let digest = Digest::of(content).to_string();
        let state = self.fake.state.lock().unwrap();
        let requests = state.storage.iter();
        requests.filter(|r| r.path.contains(&digest)).count()
    }

    fn has(&self, content: &[u8]) -> bool {
        self.blob(content).exists()
    }

    fn blob(&self, content: &[u8]) -> std::path::PathBuf {
        let blobs = self.folder.path().join("blobs/sha256");
        blobs.join(Digest::of(content).hex())
    }

    fn partial(&self, content: &[u8]) -> std::path::PathBuf {
        let partial = self.folder.path().join("dkreg/partial");
        partial.join(Digest::of(content).hex())
    }
}

fn count(folder: &Path) -> usize {
    std::fs::read_dir(folder).unwrap().count()
}

fn contents(image: &StoredImage) -> Vec<Vec<u8>> {
    let read = |layer: dkreg::StoredLayer<'_>| {
        let mut content = Vec::new();
        layer.open().unwrap().read_to_end(&mut content).unwrap();
        content
    };
    image.layers().map(read).collect()
}

#[test]
fn images_share_layers() {
    let s = setup();
    s.fake
        .add_image(Some("1"), VERSION, &[b"base", b"update 1"]);
    s.fake
        .add_image(Some("2"), VERSION, &[b"base", b"update 2"]);
    assert_eq!(
        contents(&s.pull("a:1").unwrap()),
        [&b"base"[..], b"update 1"]
    );
    assert_eq!(
        contents(&s.pull("b:2").unwrap()),
        [&b"base"[..], b"update 2"]
    );
    assert_eq!(s.downloads(b"base"), 1);
    assert_eq!(s.store.images().unwrap().len(), 2);
    assert_eq!(count(&s.folder.path().join("dkreg/partial")), 0);
}

#[test]
fn pulling_again_only_checks_the_tag() {
    let s = setup();
    let entry = s.fake.add_image(None, VERSION, &[b"base"]);
    let index =
        json!({"schemaVersion": 2, "mediaType": media_type::DOCKER_INDEX, "manifests": [entry]});
    s.fake.add_manifest(Some("1"), &index);
    let first = s.pull("a:1").unwrap();
    {
        let mut state = s.fake.state.lock().unwrap();
        state.registry.clear();
        state.storage.clear();
    }
    let second = s.pull("a:1").unwrap();
    assert_eq!(
        (first.digest(), first.index_digest()),
        (second.digest(), second.index_digest())
    );
    let state = s.fake.state.lock().unwrap();
    assert_eq!((state.registry.len(), state.storage.len()), (1, 0));
}

#[test]
fn a_moved_tag_replaces_the_image() {
    let s = setup();
    s.fake.add_image(Some("1"), "10.0.26100.1", &[b"old"]);
    s.pull("a:1").unwrap();
    s.fake.add_image(Some("1"), "10.0.26100.2", &[b"new"]);
    s.pull("a:1").unwrap();
    let images = s.store.images().unwrap();
    assert_eq!(images.len(), 1);
    assert_eq!(contents(&images[0]), [b"new"]);

    // Another Windows build is another image under the same name.
    s.fake.add_image(Some("1"), "10.0.20348.1", &[b"2022"]);
    s.pull("a:1").unwrap();
    assert_eq!(s.store.images().unwrap().len(), 2);
}

#[test]
fn finds_images_without_the_network() {
    let s = setup();
    s.fake.add_image(Some("1"), VERSION, &[b"base"]);
    let pulled = s.pull("a:1").unwrap();
    let store = ImageStore::open(s.folder.path()).unwrap();
    let name = s.fake.name("a:1");
    let find = |platform| store.find(&name, &platform).unwrap();
    let found = find(Platform::windows_amd64().build(26100)).unwrap();
    assert_eq!((found.digest(), found.name()), (pulled.digest(), &name));
    assert_eq!(found.manifest(), pulled.manifest());
    assert!(find(Platform::windows_amd64().build(20348)).is_none());
    assert!(find(Platform::linux_amd64()).is_none());
    let other = s.fake.name("a:2");
    assert!(
        store
            .find(&other, &Platform::windows_amd64())
            .unwrap()
            .is_none()
    );
}

#[test]
fn skipped_layers_are_not_downloaded() {
    let s = setup();
    s.fake.add_image(Some("1"), VERSION, &[b"base", b"update"]);
    let name = s.fake.name("a:1");
    let client = s.fake.client();
    let base = Digest::of(b"tar of base");
    let image = client
        .pull(&name)
        .platform(Platform::windows_amd64())
        .skip_layers(|layer| *layer.chain_id() == base)
        .to(&s.store)
        .unwrap();
    let stored: Vec<_> = image.layers().map(|l| l.is_stored().unwrap()).collect();
    assert_eq!(stored, [false, true]);
    assert_eq!(s.downloads(b"base"), 0);
    let missing = image.layers().next().unwrap().open();
    assert!(matches!(missing.err(), Some(Error::NotFound(_))));
    assert_eq!(image.size().unwrap(), 6);

    // The next pull without skipping completes the image.
    assert_eq!(contents(&s.pull("a:1").unwrap()), [&b"base"[..], b"update"]);
    assert_eq!(s.downloads(b"update"), 1);
}

#[test]
fn deleted_downloads_come_back_only_when_needed() {
    let s = setup();
    s.fake.add_image(Some("1"), VERSION, &[b"base"]);
    let image = s.pull("a:1").unwrap();
    let layer = image.layers().next().unwrap();
    layer.delete_download().unwrap();
    layer.delete_download().unwrap();
    assert!(!layer.is_stored().unwrap() && !s.has(b"base"));
    s.pull("a:1").unwrap();
    assert_eq!(s.downloads(b"base"), 2);
}

#[test]
fn continues_an_earlier_download() {
    let s = setup();
    let content: Vec<u8> = (0..200_000u32).map(|i| (i / 7) as u8).collect();
    s.fake.add_image(Some("1"), VERSION, &[&content]);
    std::fs::write(s.partial(&content), &content[..150_000]).unwrap();
    assert!(contents(&s.pull("a:1").unwrap())[0] == content);
    let state = s.fake.state.lock().unwrap();
    let ranges: Vec<_> = state
        .storage
        .iter()
        .filter_map(|r| r.range.clone())
        .collect();
    assert_eq!(ranges, ["bytes=150000-"]);
}

#[test]
fn starts_over_when_the_leftover_is_damaged() {
    for leftover in [&b"BAS"[..], b"BASE", b"far too long"] {
        let s = setup();
        s.fake.add_image(Some("1"), VERSION, &[b"base"]);
        std::fs::write(s.partial(b"base"), leftover).unwrap();
        assert_eq!(contents(&s.pull("a:1").unwrap()), [b"base"]);
    }
}

#[test]
fn a_failed_pull_keeps_its_progress_and_lists_nothing() {
    let s = setup();
    let content = vec![7; 100_000];
    s.fake.add_image(Some("1"), VERSION, &[&content]);
    let name = s.fake.name("a:1");
    // Get the config first, so that only the layer is cut.
    let skipping = s.fake.client();
    let pull = skipping.pull(&name).platform(Platform::windows_amd64());
    pull.skip_layers(|_| true).to(&s.store).unwrap();
    s.store.remove(&name).unwrap();

    s.fake.state.lock().unwrap().cut_downloads = 1;
    let client = s.fake.builder().retries(0).build().unwrap();
    let pull = client.pull(&name).platform(Platform::windows_amd64());
    let error = pull.to(&s.store).unwrap_err();
    assert!(matches!(error, Error::Network(_)), "{error:?}");
    assert!(s.store.images().unwrap().is_empty());
    assert_eq!(
        std::fs::metadata(s.partial(&content)).unwrap().len(),
        50_000
    );
}

#[test]
fn wrong_content_is_never_stored() {
    let s = setup();
    s.fake.add_image(Some("1"), VERSION, &[b"base"]);
    let digest = Digest::of(b"base").to_string();
    let wrong = b"evil".to_vec();
    s.fake.state.lock().unwrap().blobs.insert(digest, wrong);
    let error = s.pull("a:1").unwrap_err();
    assert!(matches!(error, Error::DigestMismatch { .. }), "{error:?}");
    assert!(!s.has(b"base") && !s.partial(b"base").exists());
    assert!(s.store.images().unwrap().is_empty());
}

#[test]
fn simultaneous_pulls_download_each_layer_once() {
    let s = setup();
    let base = vec![1; 2_000_000];
    s.fake.add_image(Some("1"), VERSION, &[&base, b"one"]);
    s.fake.add_image(Some("2"), VERSION, &[&base, b"two"]);
    let start = Barrier::new(8);
    std::thread::scope(|scope| {
        for i in 0..8 {
            let (s, start) = (&s, &start);
            scope.spawn(move || {
                // Its own store and client, as another program would have.
                let store = ImageStore::open(s.folder.path()).unwrap();
                let client = s.fake.client();
                let name = s.fake.name(&format!("a:{}", i % 2 + 1));
                start.wait();
                let pull = client.pull(&name).platform(Platform::windows_amd64());
                assert_eq!(contents(&pull.to(&store).unwrap()).len(), 2);
                store.prune().unwrap();
            });
        }
    });
    assert_eq!(s.downloads(&base), 1);
    assert_eq!(s.store.images().unwrap().len(), 2);
}

#[test]
fn reports_progress() {
    let s = setup();
    s.fake.add_image(Some("1"), VERSION, &[b"base", b"update"]);
    s.fake
        .add_image(Some("2"), VERSION, &[b"base", b"other", b"skip"]);
    s.pull("a:1").unwrap();
    let events = Mutex::new(Vec::new());
    let (client, name) = (s.fake.client(), s.fake.name("a:2"));
    client
        .pull(&name)
        .platform(Platform::windows_amd64())
        .skip_layers(|layer| *layer.digest() == Digest::of(b"skip"))
        .progress(|layer, progress| events.lock().unwrap().push((*layer.digest(), progress)))
        .to(&s.store)
        .unwrap();
    let of = |content| {
        let events = events.lock().unwrap();
        let events = events.iter().filter(|(d, _)| *d == Digest::of(content));
        events.map(|(_, progress)| *progress).collect::<Vec<_>>()
    };
    use LayerProgress::*;
    assert_eq!(of(b"base"), [AlreadyStored]);
    assert_eq!(of(b"skip"), [Skipped]);
    assert_eq!(of(b"other"), [Downloading(0), Downloading(5), Done]);
}

#[test]
fn prune_deletes_only_what_is_unused() {
    let s = setup();
    s.fake
        .add_image(Some("1"), VERSION, &[b"base", b"update 1"]);
    s.fake
        .add_image(Some("2"), VERSION, &[b"base", b"update 2"]);
    s.pull("a:1").unwrap();
    s.pull("a:2").unwrap();
    std::fs::write(s.partial(b"leftover"), b"left").unwrap();
    assert!(s.store.remove(&s.fake.name("a:1")).unwrap());
    assert!(!s.store.remove(&s.fake.name("a:1")).unwrap());
    assert!(s.has(b"update 1"), "remove alone deletes nothing");

    let pruned = s.store.prune().unwrap();
    assert!(pruned.freed > 12 && pruned.images.is_empty());
    assert!(!s.has(b"update 1") && s.has(b"base") && s.has(b"update 2"));
    assert_eq!(contents(&s.store.images().unwrap()[0]).len(), 2);
    assert_eq!(s.store.prune().unwrap().freed, 0);

    s.store.remove(&s.fake.name("a:2")).unwrap();
    s.store.prune().unwrap();
    for folder in ["blobs/sha256", "dkreg/partial", "dkreg/used", "dkreg/locks"] {
        assert_eq!(count(&s.folder.path().join(folder)), 0, "{folder}");
    }
}

#[test]
fn prune_to_removes_the_least_recently_used() {
    let s = setup();
    for tag in ["1", "2", "3"] {
        let layer = tag.repeat(100_000);
        s.fake
            .add_image(Some(tag), VERSION, &[b"base", layer.as_bytes()]);
        s.pull(&format!("a:{tag}")).unwrap();
        std::thread::sleep(Duration::from_millis(20));
    }
    // Using the oldest makes "2" the oldest.
    let first = s.fake.name("a:1");
    s.store.find(&first, &Platform::windows_amd64()).unwrap();
    let pruned = s.store.prune_to(250_000).unwrap();
    assert_eq!(pruned.images, [s.fake.name("a:2")]);
    assert!(pruned.freed > 100_000);
    assert_eq!(s.store.images().unwrap().len(), 2);
    assert!(s.has(b"base"));

    let pruned = s.store.prune_to(0).unwrap();
    assert_eq!(pruned.images.len(), 2);
    assert_eq!(count(&s.folder.path().join("blobs/sha256")), 0);
}

#[test]
fn a_damaged_manifest_is_fetched_again() {
    let s = setup();
    let entry = s.fake.add_image(None, VERSION, &[b"base"]);
    let index = json!({"schemaVersion": 2, "manifests": [entry]});
    s.fake.add_manifest(Some("1"), &index);
    s.pull("a:1").unwrap();
    let manifest = s
        .folder
        .path()
        .join("blobs/sha256")
        .join(entry.digest.hex());
    std::fs::write(&manifest, b"{}").unwrap();
    assert!(s.store.images().unwrap().is_empty());
    s.pull("a:1").unwrap();
    assert_eq!(s.store.images().unwrap().len(), 1);
}

#[test]
fn the_folder_is_an_oci_image_layout() {
    let s = setup();
    s.fake.add_image(Some("1"), VERSION, &[b"base"]);
    let image = s.pull("a:1").unwrap();
    let json = |file: &str| -> serde_json::Value {
        serde_json::from_slice(&std::fs::read(s.folder.path().join(file)).unwrap()).unwrap()
    };
    assert_eq!(json("oci-layout"), json!({"imageLayoutVersion": "1.0.0"}));
    let index = json("index.json");
    assert_eq!(index["schemaVersion"], 2);
    let entry = &index["manifests"][0];
    assert_eq!(entry["digest"], image.digest().to_string());
    assert_eq!(entry["platform"]["os.version"], VERSION);
    let name = &entry["annotations"]["org.opencontainers.image.ref.name"];
    assert_eq!(*name, s.fake.name("a:1").to_string());
}
