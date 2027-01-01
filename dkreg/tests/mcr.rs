// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! The client against the real Microsoft Container Registry and Docker Hub. These tests need
//! the network: `cargo test --test mcr -- --ignored`.

use std::io::Read;

use dkreg::{Client, ImageRef, ImageStore, Platform};

fn name(text: &str) -> ImageRef {
    format!("mcr.microsoft.com/windows/{text}").parse().unwrap()
}

#[test]
#[ignore = "downloads about 200 MB"]
fn pulls_nanoserver() {
    let folder = tempfile::tempdir().unwrap();
    let store = ImageStore::open(folder.path()).unwrap();
    let (client, name) = (Client::new().unwrap(), name("nanoserver:ltsc2025"));
    let platform = Platform::windows_amd64().build(26100);
    let image = client.pull(&name).platform(platform).to(&store).unwrap();
    for layer in image.layers() {
        let mut magic = [0; 2];
        layer.open().unwrap().read_exact(&mut magic).unwrap();
        assert_eq!(magic, [0x1f, 0x8b], "a gzip file");
    }
}

#[test]
#[ignore = "needs the network"]
fn resolves_the_windows_server_images() {
    let client = Client::new().unwrap();
    for (image, build) in [
        ("nanoserver:ltsc2022", 20348),
        ("servercore:ltsc2019", 17763),
        ("servercore:ltsc2022", 20348),
        ("servercore:ltsc2025", 26100),
        ("server:ltsc2022", 20348),
        ("server:ltsc2025", 26100),
    ] {
        let platform = Platform::windows_amd64().build(build);
        let image = client.resolve(&name(image), &platform).unwrap();
        assert!(!image.layers().is_empty());
    }
    // This tag leads straight to an image, without an index.
    let arm = Platform::new("windows", "arm64").build(26100);
    let name = name("nanoserver:ltsc2025-arm64");
    assert_eq!(client.resolve(&name, &arm).unwrap().index_digest(), None);
    assert!(client.resolve(&name, &Platform::windows_amd64()).is_err());
}

#[test]
#[ignore = "needs the network"]
fn docker_hub_hands_out_anonymous_tokens() {
    let client = Client::new().unwrap();
    let name = "hello-world:nanoserver-ltsc2022".parse().unwrap();
    let platform = Platform::windows_amd64().build(20348);
    let image = client.resolve(&name, &platform).unwrap();
    let small = image.layers().last().unwrap();
    client.open_blob(&name, small.descriptor()).unwrap();
}

#[test]
#[ignore = "needs the network"]
fn gitlab_has_its_token_service_on_another_host() {
    let client = Client::new().unwrap();
    let name = "registry.gitlab.com/gitlab-org/gitlab-runner:latest";
    client.manifest(&name.parse().unwrap()).unwrap();
}
