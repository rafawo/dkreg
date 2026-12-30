// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Pulls a large image from the Microsoft Container Registry. Needs the network
//! and several gigabytes of disk:
//!
//! `cargo test --release --test large -- --ignored --nocapture`
//!
//! `DKREG_TEST_IMAGE` chooses another image than Server Core, for example
//! `windows/server:ltsc2025`.

use std::{sync::Mutex, time::Instant};

use dkreg::{Client, ImageRef, ImageStore, Platform};

#[test]
#[ignore = "downloads several gigabytes"]
fn pulls_a_large_image() {
    let image = std::env::var("DKREG_TEST_IMAGE").unwrap_or_default();
    let image = match image.as_str() {
        "" => "windows/servercore:ltsc2025",
        image => image,
    };
    let name: ImageRef = format!("mcr.microsoft.com/{image}").parse().unwrap();
    let folder = tempfile::tempdir().unwrap();
    let store = ImageStore::open(folder.path()).unwrap();
    let client = Client::new().unwrap();
    let events = Mutex::new(0u64);
    let start = Instant::now();
    let pull = client.pull(&name).platform(Platform::windows_amd64());
    let pulled = pull
        .progress(|_, _| *events.lock().unwrap() += 1)
        .to(&store)
        .unwrap();
    let size = pulled.size().unwrap();
    println!("{name}: {size} bytes in {:?}", start.elapsed());
    let expected: u64 = pulled.layers().map(|l| l.descriptor().size).sum();
    assert_eq!(size, expected);
    assert!(*events.lock().unwrap() > 0);
}
