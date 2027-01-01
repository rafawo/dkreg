# dkreg

[![crates.io](https://img.shields.io/crates/v/dkreg.svg)](https://crates.io/crates/dkreg)
[![docs.rs](https://docs.rs/dkreg/badge.svg)](https://docs.rs/dkreg)
[![CI](https://github.com/rafawo/dkreg/actions/workflows/ci.yml/badge.svg)](https://github.com/rafawo/dkreg/actions/workflows/ci.yml)

Blocking Rust client for container registries, with first-class support for Windows images. It pulls images into a folder in which every layer exists only once, picks the right Windows version, and checks every byte against its digest.

It works with Docker Hub, the Microsoft Container Registry and any other registry that follows the [OCI distribution specification](https://github.com/opencontainers/distribution-spec), on Windows, Linux and macOS.

```rust
use dkreg::{Client, ImageStore, Platform};

let store = ImageStore::open_default()?;
let name = "mcr.microsoft.com/windows/nanoserver:ltsc2025".parse()?;
let image = Client::new()?
    .pull(&name)
    .platform(Platform::windows_amd64().build(26100))
    .to(&store)?;

for layer in image.layers() { // base layer first
    let tar_gz = layer.open()?; // impl Read + Seek
}
```

The [`dkreg` command](https://github.com/rafawo/dkreg/blob/main/dkreg-cli/README.md) does the same from a terminal: `cargo install dkreg-cli`.

## API

| Item | What it does |
| --- | --- |
| `ImageRef` | An image name, parsed by the Docker rules: `ubuntu` is `docker.io/library/ubuntu:latest` |
| `Client`, `ClientBuilder` | Connects to registries, with credentials, token service, timeout and retry settings |
| `client.pull(name)` | Downloads an image `.to(&store)`, with `platform`, `progress`, `parallel`, `skip_layers` and `cancel_on` options |
| `client.resolve`, `client.open_blob` | The `Image` for one platform, and a verifying reader over a layer, without storing anything |
| `client.manifest`, `tags`, `catalog` | A manifest with its exact bytes, the tags of a repository, the repositories of a registry |
| `ImageStore` | A folder of images: `images`, `damaged_images`, `find`, `remove`, `prune` and `prune_to` |
| `StoredImage`, `StoredLayer` | An image in the store, and its layers to `open`, `verify` or `delete_download` |
| `Platform` | What to look for: an OS, a CPU architecture, and an exact or newest acceptable Windows build |
| `Layer` | A layer's digest, media type, `diff_id` (digest of the uncompressed tar) and `chain_id` |
| `Error` | One error type that tells apart not found, access denied, rate limited, no matching platform, wrong digest, cancelled and network errors |

## The image store

- **One copy per layer.** Layers are files named by their digest, so images that share a layer share the file. Server Core images of the same release share a base layer of about 1.5 GB, and only the update layer is downloaded again.
- **Cheap to pull again.** A pull asks the registry what the tag means now, and downloads only what is missing. `store.find` uses an image without the network.
- **Safe to share.** Several programs can use one store at the same time. A layer that two of them need is downloaded once.
- **Nothing is deleted unless you ask.** `remove` takes an image off the list, `prune` deletes layers that no image uses, and `prune_to` also removes the least recently used images until the store fits a size. Neither touches what is in use, in any program: the downloads of a running pull, and the layers of a `StoredImage` that came from a pull or from `find`.
- **Repairs itself.** A pull replaces a damaged manifest or config. Layers are not read again on every pull; `verify` checks one, and deletes it if it is damaged so that the next pull gets it again. While an image can't be read, `prune` keeps layers that may be its own.
- **Works with unpacked layers.** After unpacking a layer you can delete its download with `delete_download`. `skip_layers` then keeps the next pull from fetching it, by its `chain_id`.
- **A standard format.** The folder is an [OCI image layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md). By default it is `%LOCALAPPDATA%\dkreg` on Windows and `~/.local/share/dkreg` on Linux.

## Windows versions

An image can list several Windows versions. `Platform::windows_amd64().build(20348)` takes only that build, and `.up_to_build(26100)` takes the newest one that isn't newer. Both prefer the highest revision. `Platform::host()` accepts images up to the host's own build.

A process-isolated container generally needs an image of the host's build. Hyper-V isolation also runs older ones. See [Windows container version compatibility](https://learn.microsoft.com/virtualization/windowscontainers/deploy-containers/version-compatibility).

## Design

- **Nothing unverified.** Manifests and blobs are checked against their digests, and a layer enters the store only after that. With `open_blob`, wrong content fails before the last piece is handed out, so trust it only once all of it has been read, or call `finish`. Manifests, lists and configs have a size limit.
- **Downloads resume.** A broken connection continues where it stopped, also in a later run of the program, and temporary failures are retried with growing pauses.
- **Credentials stay with their registry.** They go to the registry they were set for and its token service, never to the storage host a download is redirected to or to the other URLs a layer lists. If a registry sends them to a token service on another host, allow it with `token_service`; the ones of Docker Hub and GitLab.com are known.
- **Proxies.** The system's proxy is used, or the one in `HTTPS_PROXY`, `HTTP_PROXY` and `NO_PROXY`, except for registries on this computer.
- **Blocking API.** The network code runs on one background thread. The calls block, so inside async code run them on a blocking thread.
- **No dependency types in the API.** The HTTP work is done by [oci-client](https://crates.io/crates/oci-client), which is an internal detail.

## Features

- `oci-client` (default): the `Client`. It needs one of the other two features. Without it, dkreg has no network code, and can only read and clean up images that are already in a store.
- `native-tls` (default): TLS from the operating system: SChannel on Windows, OpenSSL on Linux, where building needs its headers. It is used if both are on.
- `rustls`: TLS from rustls instead, for systems without OpenSSL:

```toml
dkreg = { version = "0.1", default-features = false, features = ["rustls"] }
```

## Tests

`cargo test` runs against a fake registry and needs no network. `cargo test -p dkreg --test mcr -- --ignored` also downloads the nanoserver image, about 200 MB, from the Microsoft Container Registry. `cargo test --release -p dkreg --test large -- --ignored` pulls Server Core, about 2.4 GB, or the image in `DKREG_TEST_IMAGE`.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

## Changelog

### 0.1.0

First release.

- `Client` pulls an image for a platform, with verification, resume, parallel downloads, progress and cancellation, and lists tags and repositories.
- `ImageStore` keeps images in an OCI image layout with one copy of each layer, shared between programs, with cleanup by size that leaves alone what is in use.
- `Platform` selects a Windows image by build.
- Anonymous, password and token sign-in, with the token exchange that Docker Hub and GitLab use.
- Docker (schema 2) and OCI manifests and image indexes.
