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
    sync::{
        Arc, Barrier, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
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

impl Setup {
    /// Sends half of this content, and the rest after this time.
    fn stall(&self, content: &[u8], time: Duration) {
        let stall = Some((Digest::of(content), time));
        self.fake.state.lock().unwrap().stall = stall;
    }

    fn wait_for(&self, partial: &[u8]) {
        while !std::fs::metadata(self.partial(partial)).is_ok_and(|m| m.len() > 0) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}

const SOON: Duration = Duration::from_secs(3);

fn count(folder: &Path) -> usize {
    std::fs::read_dir(folder).unwrap().count()
}

fn contents(image: &StoredImage) -> Vec<Vec<u8>> {
    let read = |layer: dkreg::StoredLayer| {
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

    // Now it is an image for an older build. Offline use must not prefer the
    // newer one, which the name no longer leads to.
    s.fake.add_image(Some("1"), "10.0.20348.1", &[b"2022"]);
    s.pull("a:1").unwrap();
    assert_eq!(s.store.images().unwrap().len(), 1);
    let found = s
        .store
        .find(&s.fake.name("a:1"), &Platform::windows_amd64());
    assert_eq!(contents(&found.unwrap().unwrap()), [b"2022"]);
}

#[test]
fn keeps_an_image_per_windows_build() {
    let s = setup();
    let publish = |versions: [&str; 2]| {
        let entries = versions.map(|v| s.fake.add_image(None, v, &[v.as_bytes()]));
        let index = json!({"schemaVersion": 2, "manifests": entries});
        s.fake.add_manifest(Some("1"), &index);
    };
    let (client, name) = (s.fake.client(), s.fake.name("a:1"));
    let pull = |build| {
        let pull = client.pull(&name);
        let pull = pull.platform(Platform::windows_amd64().build(build));
        pull.to(&s.store).unwrap()
    };
    publish(["10.0.20348.1", "10.0.26100.1"]);
    pull(20348);
    pull(26100);
    assert_eq!(s.store.images().unwrap().len(), 2);
    // The next monthly update replaces only the build that is pulled.
    publish(["10.0.20348.2", "10.0.26100.2"]);
    pull(26100);
    let images = s.store.images().unwrap();
    let mut versions: Vec<_> = images.iter().flat_map(contents).collect();
    versions.sort();
    assert_eq!(versions, [&b"10.0.20348.1"[..], b"10.0.26100.2"]);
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
        .skip_layers(|layer| layer.chain_id() == base)
        .to(&s.store)
        .unwrap();
    let stored: Vec<_> = image.layers().map(|l| l.is_stored().unwrap()).collect();
    assert_eq!(stored, [false, true]);
    assert_eq!(s.downloads(b"base"), 0);
    let missing = image.layers().next().unwrap().open();
    assert!(matches!(missing.err(), Some(Error::LayerNotStored(_))));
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
    assert!(layer.delete_download().unwrap());
    assert!(!layer.delete_download().unwrap());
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
        .skip_layers(|layer| layer.digest() == Digest::of(b"skip"))
        .progress(|layer, progress| events.lock().unwrap().push((layer.digest(), progress)))
        .to(&s.store)
        .unwrap();
    let of = |content| {
        let events = events.lock().unwrap();
        let events = events.iter().filter(|(d, _)| *d == Digest::of(content));
        events.map(|(_, progress)| *progress).collect::<Vec<_>>()
    };
    use LayerProgress::*;
    assert_eq!(of(b"base"), [Queued, AlreadyStored]);
    assert_eq!(of(b"skip"), [Skipped]);
    assert_eq!(of(b"other"), [Queued, Downloading(0), Downloading(5), Done]);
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
    let names: Vec<_> = pruned.images.iter().map(|image| &image.name).collect();
    assert_eq!(names, [&s.fake.name("a:2")]);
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

#[test]
fn images_in_use_are_not_deleted() {
    let s = setup();
    s.fake.add_image(Some("1"), VERSION, &[b"base", b"update"]);
    let name = s.fake.name("a:1");
    let pulled = s.pull("a:1").unwrap();
    // As another program would.
    let other = ImageStore::open(s.folder.path()).unwrap();
    let found = other.find(&name, &Platform::windows_amd64()).unwrap();
    let found = found.unwrap();

    assert!(other.prune_to(0).unwrap().images.is_empty());
    other.remove(&name).unwrap();
    assert_eq!(other.prune().unwrap().freed, 0);
    assert_eq!(contents(&pulled).len(), 2);

    // Whoever is last deletes a layer.
    let (ours, theirs) = (
        pulled.layers().next().unwrap(),
        found.layers().next().unwrap(),
    );
    assert!(!ours.delete_download().unwrap() && s.has(b"base"));
    assert!(theirs.delete_download().unwrap() && !s.has(b"base"));

    drop((found, theirs, pulled));
    other.prune().unwrap();
    assert!(s.has(b"update"), "a layer is enough to keep the image");
    drop(ours);
    other.prune().unwrap();
    assert_eq!(count(&s.folder.path().join("blobs/sha256")), 0);
    assert_eq!(count(&s.folder.path().join("dkreg/locks")), 0);
}

#[test]
fn prune_does_not_disturb_a_running_pull() {
    let s = setup();
    let slow = vec![1; 1_000_000];
    s.fake.add_image(Some("1"), VERSION, &[b"base", &slow]);
    s.stall(&slow, Duration::from_millis(700));
    std::thread::scope(|scope| {
        let pull = scope.spawn(|| s.pull("a:1").unwrap());
        s.wait_for(&slow);
        std::fs::write(s.partial(b"leftover"), b"left").unwrap();
        let start = Instant::now();
        assert_eq!(s.store.prune_to(0).unwrap().freed, 4);
        assert!(start.elapsed() < Duration::from_millis(500), "it waited");
        assert_eq!(contents(&pull.join().unwrap()).len(), 2);
    });
    assert_eq!(s.downloads(&slow), 1);
}

#[test]
fn pulls_survive_constant_pruning() {
    let s = setup();
    s.fake.add_image(Some("1"), VERSION, &[b"base", b"one"]);
    s.fake.add_image(Some("2"), VERSION, &[b"base", b"two"]);
    let done = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let pruning = scope.spawn(|| {
            let store = ImageStore::open(s.folder.path()).unwrap();
            while !done.load(Ordering::Relaxed) {
                store.prune_to(0).unwrap();
            }
        });
        let pulls: Vec<_> = ["a:1", "a:2"]
            .map(|name| {
                let s = &s;
                scope.spawn(move || {
                    for _ in 0..25 {
                        assert_eq!(contents(&s.pull(name).unwrap()).len(), 2);
                    }
                })
            })
            .into();
        let results: Vec<_> = pulls.into_iter().map(|pull| pull.join()).collect();
        done.store(true, Ordering::Relaxed);
        pruning.join().unwrap();
        assert!(results.iter().all(|result| result.is_ok()));
    });
}

#[test]
fn a_pull_can_be_cancelled() {
    let s = setup();
    let slow = vec![1; 1_000_000];
    s.fake.add_image(Some("1"), VERSION, &[&slow]);
    s.stall(&slow, Duration::from_secs(20));
    let (flag, start) = (Arc::new(AtomicBool::new(false)), Instant::now());
    std::thread::scope(|scope| {
        let pull = scope.spawn(|| {
            let (client, name) = (s.fake.client(), s.fake.name("a:1"));
            let pull = client.pull(&name).platform(Platform::windows_amd64());
            pull.cancel_on(flag.clone()).to(&s.store)
        });
        s.wait_for(&slow);
        flag.store(true, Ordering::Relaxed);
        let error = pull.join().unwrap().unwrap_err();
        assert!(matches!(error, Error::Cancelled), "{error:?}");
    });
    assert!(start.elapsed() < SOON);
    assert!(s.partial(&slow).exists());
}

#[test]
fn waiting_for_another_pull_can_be_cancelled() {
    let s = setup();
    let slow = vec![1; 1_000_000];
    s.fake.add_image(Some("1"), VERSION, &[&slow]);
    s.stall(&slow, Duration::from_secs(1));
    std::thread::scope(|scope| {
        let first = scope.spawn(|| s.pull("a:1").unwrap());
        s.wait_for(&slow);
        let flag = Arc::new(AtomicBool::new(false));
        let (client, name) = (s.fake.client(), s.fake.name("a:1"));
        let pull = client.pull(&name).platform(Platform::windows_amd64());
        let result = pull
            .cancel_on(flag.clone())
            .progress(|_, progress| {
                if progress == LayerProgress::Waiting {
                    flag.store(true, Ordering::Relaxed);
                }
            })
            .to(&s.store);
        assert!(matches!(result, Err(Error::Cancelled)), "{result:?}");
        first.join().unwrap();
    });
}

#[test]
fn a_failure_stops_the_other_layers() {
    let s = setup();
    let slow = vec![1; 1_000_000];
    s.fake.add_image(Some("1"), VERSION, &[&slow, b"gone"]);
    s.stall(&slow, Duration::from_secs(20));
    let gone = Digest::of(b"gone").to_string();
    s.fake.state.lock().unwrap().blobs.remove(&gone);
    let start = Instant::now();
    let error = s.pull("a:1").unwrap_err();
    assert!(matches!(&error, Error::NotFound(what) if what.contains(&gone)));
    assert!(start.elapsed() < SOON);
}

#[test]
fn a_panic_in_a_callback_stops_the_pull() {
    let s = setup();
    let slow = vec![1; 1_000_000];
    s.fake.add_image(Some("1"), VERSION, &[&slow, b"base"]);
    s.stall(&slow, Duration::from_secs(20));
    let start = Instant::now();
    let pull = || {
        let (client, name) = (s.fake.client(), s.fake.name("a:1"));
        let pull = client.pull(&name).platform(Platform::windows_amd64());
        let pull = pull.progress(|_, progress| {
            if progress == LayerProgress::Done {
                panic!("from the callback");
            }
        });
        pull.to(&s.store)
    };
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(pull)).unwrap_err();
    assert_eq!(panic.downcast_ref(), Some(&"from the callback"));
    assert!(start.elapsed() < SOON);
}

#[test]
fn damaged_files_are_repaired() {
    let s = setup();
    s.fake.add_image(Some("1"), VERSION, &[b"base"]);
    let image = s.pull("a:1").unwrap();
    let config = image.manifest().config.digest;
    let config = s.folder.path().join("blobs/sha256").join(config.hex());
    // The same size, which hides the damage.
    let damaged = vec![b' '; std::fs::metadata(&config).unwrap().len() as usize];
    std::fs::write(&config, damaged).unwrap();
    std::fs::write(s.blob(b"base"), b"BASE").unwrap();
    assert!(s.store.images().unwrap().is_empty());
    assert_eq!(s.store.damaged_images().unwrap(), [s.fake.name("a:1")]);

    // Even while another program uses the image.
    let again = s.pull("a:1").unwrap();
    assert!(s.store.damaged_images().unwrap().is_empty());
    let layer = again.layers().next().unwrap();
    let error = layer.verify().unwrap_err();
    assert!(matches!(error, Error::DigestMismatch { .. }), "{error:?}");
    assert!(!layer.is_stored().unwrap());
    let repaired = s.pull("a:1").unwrap();
    repaired.layers().next().unwrap().verify().unwrap();
    assert_eq!(contents(&repaired), [b"base"]);
}

#[test]
fn a_pinned_image_that_is_stored_needs_no_network() {
    let s = setup();
    let entry = s.fake.add_image(None, VERSION, &[b"base"]);
    let name = format!("a@{}", entry.digest);
    s.pull(&name).unwrap();
    s.fake.state.lock().unwrap().registry.clear();
    s.pull(&name).unwrap();
    assert!(s.fake.state.lock().unwrap().registry.is_empty());
    // A tag next to the digest doesn't make it another image.
    s.pull(&format!("a:1@{}", entry.digest)).unwrap();
    assert_eq!(s.store.images().unwrap().len(), 1);
}

#[test]
fn the_index_tells_the_platform_if_the_config_does_not() {
    let s = setup();
    // The config has an empty version.
    let mut entry = s.fake.add_image(None, "", &[b"base"]);
    let platform = json!({"os": "windows", "architecture": "amd64", "os.version": VERSION});
    entry.platform = serde_json::from_value(platform).unwrap();
    let index = json!({"schemaVersion": 2, "manifests": [entry]});
    s.fake.add_manifest(Some("1"), &index);
    let image = s.pull("a:1").unwrap();
    assert_eq!(image.platform().os_version.as_deref(), Some(VERSION));
    let name = s.fake.name("a:1");
    let find = |build| {
        let platform = Platform::windows_amd64().build(build);
        s.store.find(&name, &platform).unwrap()
    };
    assert!(find(26100).is_some() && find(20348).is_none());
}

#[test]
fn a_repeated_layer_counts_once() {
    let s = setup();
    s.fake
        .add_image(Some("1"), VERSION, &[b"base", b"empty", b"empty"]);
    let image = s.pull("a:1").unwrap();
    assert_eq!(image.size().unwrap(), 9);
    assert_eq!(contents(&image).len(), 3);
    assert_eq!(s.downloads(b"empty"), 1);

    // Unpack a layer, delete it, and go on.
    for layer in image.layers() {
        drop(layer.open().unwrap());
        layer.delete_download().unwrap();
    }
    assert!(!s.has(b"base") && !s.has(b"empty"));
}

#[test]
fn keeps_what_is_not_ours() {
    let s = setup();
    s.fake.add_image(Some("1"), VERSION, &[b"base"]);
    s.pull("a:1").unwrap();
    let list = s.folder.path().join("index.json");
    let mut index: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&list).unwrap()).unwrap();
    index["annotations"] = json!({"x": "y"});
    index["manifests"][0]["artifactType"] = "z".into();
    // An entry without a name of ours, and one that dkreg can't read.
    let other = s.fake.add_image(None, VERSION, &[b"x"]);
    let sha512 =
        json!({"mediaType": "m", "digest": format!("sha512:{}", "0".repeat(128)), "size": 1});
    let entries = index["manifests"].as_array_mut().unwrap();
    entries.extend([serde_json::to_value(&other).unwrap(), sha512.clone()]);
    std::fs::write(&list, index.to_string()).unwrap();
    let foreign = s.folder.path().join("blobs/sha256/README");
    std::fs::write(&foreign, b"hi").unwrap();

    s.fake.add_image(Some("2"), VERSION, &[b"base"]);
    s.pull("a:2").unwrap();
    // Damaged or not, an image without a name is for others to remove.
    assert_eq!(s.store.prune_to(0).unwrap().images.len(), 2);
    let index: serde_json::Value = serde_json::from_slice(&std::fs::read(&list).unwrap()).unwrap();
    assert!(index["manifests"].as_array().unwrap().contains(&sha512));
    assert_eq!(index["annotations"]["x"], "y");
    assert_eq!(index["manifests"][0]["digest"], other.digest.to_string());
    assert!(foreign.exists());
}

#[test]
fn a_leftover_temporary_file_is_not_in_the_way() {
    let s = setup();
    s.fake.add_image(Some("1"), VERSION, &[b"base"]);
    let leftover = s.folder.path().join("dkreg/partial/0.tmp");
    std::fs::write(&leftover, b"of another program").unwrap();
    s.pull("a:1").unwrap();
    assert_eq!(std::fs::read(&leftover).unwrap(), b"of another program");
    s.store.prune().unwrap();
    assert!(!leftover.exists());
}

#[test]
fn does_not_open_the_store_of_another_version() {
    let s = setup();
    std::fs::write(s.folder.path().join("dkreg/version"), "2").unwrap();
    let error = ImageStore::open(s.folder.path()).unwrap_err();
    assert!(matches!(error, Error::InvalidManifest(_)), "{error:?}");
}

#[test]
#[cfg(unix)]
fn an_unreadable_list_is_not_replaced() {
    let s = setup();
    let list = s.folder.path().join("index.json");
    std::fs::remove_file(&list).unwrap();
    // A link to itself can't be followed, which looks like a missing file.
    std::os::unix::fs::symlink(&list, &list).unwrap();
    assert!(ImageStore::open(s.folder.path()).is_err());
    assert!(std::fs::symlink_metadata(&list).unwrap().is_symlink());
}

#[test]
#[cfg(windows)]
fn prune_goes_on_after_a_file_it_cannot_delete() {
    use std::os::windows::fs::OpenOptionsExt;
    let s = setup();
    s.fake.add_image(Some("1"), VERSION, &[b"base", b"update"]);
    s.pull("a:1").unwrap();
    s.store.remove(&s.fake.name("a:1")).unwrap();
    let mut open = std::fs::File::options();
    let file = open.read(true).share_mode(1).open(s.blob(b"base")).unwrap();
    let pruned = s.store.prune().unwrap();
    assert_eq!(
        pruned.kept,
        [s.store
            .folder()
            .join("blobs/sha256")
            .join(Digest::of(b"base").hex())]
    );
    assert!(s.has(b"base") && !s.has(b"update"));
    drop(file);
    assert_eq!(s.store.prune().unwrap().freed, 4);
}

#[test]
fn prune_keeps_the_layers_of_a_damaged_image() {
    let s = setup();
    s.fake.add_image(Some("1"), VERSION, &[b"base"]);
    let digest = s.pull("a:1").unwrap().digest();
    let manifest = s.folder.path().join("blobs/sha256").join(digest.hex());
    std::fs::write(manifest, b"{}").unwrap();
    s.store.prune().unwrap();
    assert!(s.has(b"base"));
    s.pull("a:1").unwrap();
    assert_eq!(s.downloads(b"base"), 1);
}

#[test]
fn cancelling_works_while_data_keeps_coming() {
    let s = setup();
    s.fake.add_image(Some("1"), VERSION, &[b"base"]);
    let (client, name) = (s.fake.client(), s.fake.name("a:1"));
    let flag = Arc::new(AtomicBool::new(true));
    let pull = client.pull(&name).platform(Platform::windows_amd64());
    let error = pull.cancel_on(flag).to(&s.store).unwrap_err();
    assert!(matches!(error, Error::Cancelled), "{error:?}");
    assert!(s.fake.state.lock().unwrap().registry.is_empty());
}
