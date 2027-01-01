# dkreg-cli

[![crates.io](https://img.shields.io/crates/v/dkreg-cli.svg)](https://crates.io/crates/dkreg-cli)
[![CI](https://github.com/rafawo/dkreg/actions/workflows/ci.yml/badge.svg)](https://github.com/rafawo/dkreg/actions/workflows/ci.yml)

The `dkreg` command pulls container images without Docker. It picks the right Windows version, checks every byte, resumes interrupted downloads, and keeps each layer only once however many images share it.

```console
> cargo install dkreg-cli

> dkreg pull mcr.microsoft.com/windows/nanoserver:ltsc2025
e730369f6f4e 195 MB downloaded
mcr.microsoft.com/windows/nanoserver:ltsc2025
windows/amd64 10.0.26100.34034
195 MB in 1 layer, in C:\Users\me\AppData\Local\dkreg
```

Building needs Rust 1.85, and on Linux the OpenSSL headers (`libssl-dev` or `openssl-devel`). Without them, use `cargo install dkreg-cli --no-default-features --features rustls`.

| Command | What it does |
| --- | --- |
| `dkreg pull <image>` | Download an image, or only the layers of it that are missing |
| `dkreg extract <image>` | Download a Windows image and unpack its layers for containers (Windows only) |
| `dkreg images` | List the images in the store |
| `dkreg rm <image>...` | Take images off the list |
| `dkreg prune` | Delete layers that no image uses; `--max-size 20GB` also removes the least recently used images, `--extracted` also deletes unpacked layers (Windows only) |
| `dkreg tags <repository>` | List the tags of a repository |
| `dkreg manifest <image>` | Print a manifest as the registry sends it |
| `dkreg catalog <registry>` | List the repositories of a registry |

## Choosing a platform

By default `pull` looks for the platform of this computer. On Windows it takes the newest image that isn't newer than the computer's own build.

```console
> dkreg pull --windows-build 20348 mcr.microsoft.com/windows/servercore:ltsc2022
> dkreg pull --platform linux/arm64 ubuntu:24.04
```

`--windows-build` takes only that build, and also works on Linux and macOS, where it means `windows/amd64`.

## Using the layers

`pull` and `images` print JSON with `--json`, including the path, digest, `diffId` and `chainId` of each layer, base layer first. The path is `null` if the download was deleted or never needed. Layers are stored as the registry sends them, usually as `.tar.gz`.

The store is an [OCI image layout](https://github.com/opencontainers/image-spec/blob/main/image-layout.md) that other programs using the [dkreg library](https://crates.io/crates/dkreg) share. Choose another folder with `--store` or `DKREG_STORE`.

`prune` leaves alone what another program is using, such as the downloads of a running pull.

`tags` and `catalog` print a JSON array with `--json`. `manifest` prints exactly the bytes that the digest of the image covers.

## Unpacking Windows images

On Windows, `extract` also unpacks the layers, ready for the Host Compute Service. It uses [hcs-rs](https://crates.io/crates/hcs-rs) and needs no other tool. Run it as administrator.

```console
> dkreg extract --delete-downloads mcr.microsoft.com/windows/servercore:ltsc2025
```

It prints the folder of each layer, base layer first. `--json` adds the `folder` and the `id` that the Host Compute Service knows each layer by. `--offline` unpacks an image that `pull` downloaded before, and shows the folders again without asking the registry.

Layers that are compressed with zstd can't be unpacked.

Each layer is unpacked once, however many images share it, and isn't downloaded again even if its download was deleted. Don't rename the folders, because layers refer to each other by folder name.

The folders are in `layers` inside the store, or where `--layers` or `DKREG_LAYERS` says. To delete the ones that no image uses, run `dkreg rm <image>` and then `dkreg prune --extracted`, once no container uses them. That only deletes layers that `dkreg` unpacked and that no other image store of `dkreg` uses. Give programs that unpack layers through the hcs-rs library a folder of their own, because `dkreg` can't know which of its layers they use. `--max-size` and the freed bytes don't include unpacked layers.

## Signing in

Set `DKREG_USER` and `DKREG_PASSWORD`, or `DKREG_TOKEN` for a bearer token. They are sent only to the registry in the command and its token service. If they are set for every command, also set `DKREG_REGISTRY` to the registry they are for, so that no other one gets them.

If the token service is on another host, `dkreg` refuses to send the password there and tells you the address. Add `--token-service` with it if you trust it. It has to use `https`. The ones of Docker Hub and GitLab.com are known.

`--plain-http` allows a local registry without TLS.

## License

Licensed under either of [Apache License, Version 2.0](https://github.com/rafawo/dkreg/blob/main/LICENSE-APACHE) or [MIT license](https://github.com/rafawo/dkreg/blob/main/LICENSE-MIT) at your option.

## Changelog

### 0.1.0

First release, with the `pull`, `extract`, `images`, `rm`, `prune`, `tags`, `manifest` and `catalog` commands.
