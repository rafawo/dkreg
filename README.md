# dkreg

[![crates.io](https://img.shields.io/crates/v/dkreg.svg)](https://crates.io/crates/dkreg)
[![docs.rs](https://docs.rs/dkreg/badge.svg)](https://docs.rs/dkreg)
[![CI](https://github.com/rafawo/dkreg/actions/workflows/ci.yml/badge.svg)](https://github.com/rafawo/dkreg/actions/workflows/ci.yml)

Blocking Rust client for container registries, with first-class support for Windows images. It resolves an image name to the image for one platform, picks the right Windows version, and reads its layers, checking every byte against its digest.

It works with Docker Hub, the Microsoft Container Registry and any other registry that follows the [OCI distribution specification](https://github.com/opencontainers/distribution-spec), on Windows, Linux and macOS.

```rust
use dkreg::{Client, ImageRef, Platform};

let client = Client::new()?;
let name: ImageRef = "mcr.microsoft.com/windows/nanoserver:ltsc2025".parse()?;
let image = client.resolve(&name, &Platform::windows_amd64().build(26100))?;

for layer in image.layers() { // base layer first
    let mut tar_gz = client.open_blob(&name, layer.descriptor())?;
    let mut file = std::fs::File::create(layer.digest().hex())?;
    std::io::copy(&mut tar_gz, &mut file)?;
}
```

## API

| Item | What it does |
| --- | --- |
| `ImageRef` | An image name, parsed by the Docker rules: `ubuntu` is `docker.io/library/ubuntu:latest` |
| `Client`, `ClientBuilder` | Connects to registries, with credentials, timeout and retry settings |
| `client.resolve(name, platform)` | The `Image` for one platform: its manifest, config and layers |
| `client.open_blob(name, descriptor)` | A `BlobReader` over a layer or config, which is a `std::io::Read` |
| `client.manifest`, `tags`, `catalog` | A manifest with its exact bytes, the tags of a repository, the repositories of a registry |
| `Platform` | What to look for: an OS, a CPU architecture, and an exact or newest acceptable Windows build |
| `Layer` | A layer's digest, media type, `diff_id` (digest of the uncompressed tar) and `chain_id` |
| `Error` | One error type that tells apart not found, access denied, rate limited, no matching platform, wrong digest and network errors |

## Windows versions

An image can list several Windows versions. `Platform::windows_amd64().build(20348)` takes only that build, and `.up_to_build(26100)` takes the newest one that isn't newer. Both prefer the highest revision. `Platform::host()` accepts images up to the host's own build.

A process-isolated container generally needs an image of the host's build. Hyper-V isolation also runs older ones. See [Windows container version compatibility](https://learn.microsoft.com/virtualization/windowscontainers/deploy-containers/version-compatibility).

## Design

- **Nothing unverified.** Manifests and blobs are checked against their digests. The last read of a blob fails if its content is wrong, so trust the content only once a read has returned `Ok(0)`.
- **Downloads resume.** A broken connection continues where it stopped, and temporary failures are retried with growing pauses.
- **Credentials stay with their registry.** They go to the registry they were set for and its token service, never to the storage host a download is redirected to or to the other URLs a layer lists.
- **Blocking API.** The network code runs on one background thread. The calls block, so inside async code run them on a blocking thread.
- **No dependency types in the API.** The HTTP work is done by [oci-client](https://crates.io/crates/oci-client), which is an internal detail.

## Features

- `oci-client` (default): the `Client`. Without it, only the image name, digest, platform and manifest types are built, with no network code.
- `native-tls` (default): TLS from the operating system: SChannel on Windows, OpenSSL on Linux.
- `rustls`: TLS from rustls instead, for systems without OpenSSL:

```toml
dkreg = { version = "0.1", default-features = false, features = ["oci-client", "rustls"] }
```

## Tests

`cargo test` runs against a fake registry and needs no network. `cargo test --test mcr -- --ignored` also downloads the nanoserver image, about 200 MB, from the Microsoft Container Registry.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.

## Changelog

### 0.1.0

First release.

- `Client` resolves an image for a platform, reads its layers with verification and resume, and lists tags and repositories.
- `Platform` selects a Windows image by build.
- Anonymous, password and token sign-in, with the token exchange that Docker Hub uses.
- Docker (schema 2) and OCI manifests and image indexes.
