// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Unpacks images with the command. The test with a real image needs the
//! network and administrator rights:
//!
//! `cargo test -p dkreg-cli --test extract -- --ignored --nocapture`
//!
//! `DKREG_TEST_IMAGE` chooses another image, for example
//! `windows/servercore:ltsc2025`.
#![cfg(windows)]

#[path = "../../dkreg/tests/fake/mod.rs"]
mod fake;

use std::{
    path::Path,
    process::{Command, Output},
    time::Instant,
};

fn dkreg(store: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_dkreg"))
        .args(args)
        .env("DKREG_STORE", store)
        .env_remove("DKREG_LAYERS")
        .output()
        .unwrap()
}

/// Standard output and standard error of a command that has to succeed.
fn run(store: &Path, args: &[&str]) -> (String, String) {
    let output = dkreg(store, args);
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{args:?}: {error}");
    (String::from_utf8(output.stdout).unwrap(), error)
}

/// The names of the unpacked layers' folders, finished or not.
fn folders(store: &Path) -> Vec<String> {
    std::fs::read_dir(store.join("layers"))
        .unwrap()
        .map(|entry| entry.unwrap())
        .filter(|entry| entry.file_type().unwrap().is_dir())
        .map(|entry| entry.file_name().into_string().unwrap())
        // Notes on who uses which layer.
        .filter(|name| name != "dkreg")
        .collect()
}

#[test]
#[ignore = "downloads an image and needs administrator rights"]
fn extracts_an_image_once() {
    // Several small layers on top of Nano Server.
    let image = match std::env::var("DKREG_TEST_IMAGE").unwrap_or_default() {
        image if image.is_empty() => "dotnet/runtime:8.0-nanoserver-ltsc2022".into(),
        image => image,
    };
    let image = &format!("mcr.microsoft.com/{image}");
    let folder = tempfile::tempdir().unwrap();
    let store = folder.path();

    let start = Instant::now();
    let (json, progress) = run(store, &["extract", "--json", "--delete-downloads", image]);
    println!("{image} in {:?}\n{progress}{json}", start.elapsed());
    let extracted: serde_json::Value = serde_json::from_str(&json).unwrap();
    let layers = extracted["layers"].as_array().unwrap();
    assert_eq!(progress.matches("unpacking").count(), layers.len());
    for layer in layers {
        let folder = Path::new(layer["folder"].as_str().unwrap());
        assert!(folder.join("Files").is_dir(), "{layer}");
        let hex = layer["chainId"].as_str().unwrap();
        assert!(hex.ends_with(folder.file_name().unwrap().to_str().unwrap()));
        assert_eq!(layer["id"].as_str().unwrap().len(), 36);
        assert!(layer["path"].is_null(), "{layer}");
    }
    let base = Path::new(layers[0]["folder"].as_str().unwrap());
    assert!(base.join(r"Files\Windows\System32\ntdll.dll").is_file());
    assert_eq!(folders(store).len(), layers.len());

    // Again, without the downloads.
    let (text, progress) = run(store, &["extract", image]);
    assert_eq!(progress.matches("already unpacked").count(), layers.len());
    assert!(!progress.contains("downloaded"), "{progress}");
    assert!(text.ends_with(&format!(
        "{}\n",
        layers.last().unwrap()["folder"].as_str().unwrap()
    )));

    let (offline, _) = run(store, &["extract", "--offline", image]);
    assert_eq!(offline, text);

    // Another image store with the same folder of layers.
    let other = tempfile::tempdir().unwrap();
    let shared = store.join("layers");
    let shared = ["--layers", shared.to_str().unwrap()];
    let args = [&["extract", image], &shared[..]].concat();
    let (text, _) = run(other.path(), &args);
    assert!(
        text.ends_with(&offline[offline.find('\n').unwrap()..]),
        "{text}"
    );

    run(store, &["prune", "--extracted"]);
    assert_eq!(folders(store).len(), layers.len());
    run(other.path(), &["rm", image]);
    let args = [&["prune", "--extracted"], &shared[..]].concat();
    let (text, _) = run(other.path(), &args);
    assert!(
        !text.contains("removed"),
        "the first store uses them: {text}"
    );
    run(store, &["rm", image]);
    run(store, &["prune"]);
    assert_eq!(folders(store).len(), layers.len());
    let (text, _) = run(store, &["prune", "--extracted"]);
    assert_eq!(text.matches("removed").count(), layers.len());
    assert_eq!(folders(store), [""; 0]);
}

#[test]
#[ignore = "downloads an image and needs administrator rights"]
fn prune_removes_leftovers_but_no_layers_of_others() {
    let image = "mcr.microsoft.com/windows/nanoserver:ltsc2022";
    let folder = tempfile::tempdir().unwrap();
    let store = folder.path();
    run(store, &["extract", image]);
    let [hex] = &folders(store)[..] else {
        panic!("Nano Server has one layer")
    };
    let layer = store.join("layers").join(hex);
    let description = layer.with_extension("json");

    // As if deleting or unpacking it was interrupted.
    std::fs::remove_file(&description).unwrap();
    run(store, &["rm", image]);
    let (text, _) = run(store, &["prune", "--extracted"]);
    assert!(text.contains("removed what was left"), "{text}");
    assert_eq!(folders(store), [""; 0]);
    let (text, _) = run(store, &["prune", "--extracted"]);
    assert!(!text.contains("removed"), "{text}");
    run(store, &["extract", image]);

    // As if another program deleted it and unpacked it again.
    let file = std::fs::File::options().write(true).open(&description);
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(3600);
    file.unwrap().set_modified(past).unwrap();
    run(store, &["rm", image]);
    let (text, _) = run(store, &["prune", "--extracted"]);
    assert!(!text.contains("removed"), "{text}");
    assert_eq!(folders(store).len(), 1);
}

#[test]
#[ignore = "needs administrator rights"]
fn a_layer_that_is_not_a_tar_leaves_nothing_behind() {
    let fake = fake::Fake::start();
    fake.add_image(Some("1"), "10.0.17763.1", &[b"not a tar"]);
    let folder = tempfile::tempdir().unwrap();
    let image = format!("{}/a:1", fake.address);
    let output = dkreg(folder.path(), &["extract", "--plain-http", &image]);
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let error = String::from_utf8(output.stderr).unwrap();
    println!("{error}");
    assert!(error.contains("error: unpacking layer"), "{error}");
    assert_eq!(folders(folder.path()), [""; 0]);
}
