// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! The `dkreg` command.

#[cfg(windows)]
mod extract;
mod output;
mod size;

use std::{path::PathBuf, process::ExitCode};

use clap::{Args, Parser, Subcommand};
use dkreg::{Client, Credentials, Error, ImageRef, ImageStore, Platform, Result, StoredImage};
use serde_json::json;

use output::{Progress, ago, print};
use size::{human, parse_size};

const SIGN_IN: &str = "\
To sign in to a registry, set DKREG_USER and DKREG_PASSWORD, or DKREG_TOKEN. They
are sent only to the registry in the command and its token service.";

/// Pull container images without Docker.
///
/// Image names follow the Docker rules: `ubuntu` is
/// `docker.io/library/ubuntu:latest`.
#[derive(Parser)]
#[command(name = "dkreg", version, after_help = SIGN_IN)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Download an image into the store
    Pull {
        /// The image, such as mcr.microsoft.com/windows/nanoserver:ltsc2025
        image: ImageRef,
        #[command(flatten)]
        platform: PlatformArgs,
        /// How many layers to download at the same time
        #[arg(long, default_value_t = 3)]
        parallel: usize,
        /// Print the image and the paths of its layers as JSON
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        store: StoreArgs,
        #[command(flatten)]
        registry: RegistryArgs,
    },
    /// Download a Windows image and unpack its layers for containers. Run as
    /// administrator
    #[cfg(windows)]
    Extract {
        /// The image, such as mcr.microsoft.com/windows/nanoserver:ltsc2025
        image: ImageRef,
        /// Take only this Windows build, such as 26100 for Windows Server 2025
        /// [default: the newest that isn't newer than this computer's]
        #[arg(long, value_name = "BUILD")]
        windows_build: Option<u32>,
        /// Delete each download once it is unpacked, to save disk space
        #[arg(long)]
        delete_downloads: bool,
        /// Print the image and the folders of its layers as JSON
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        layers: LayersArgs,
        #[command(flatten)]
        store: StoreArgs,
        #[command(flatten)]
        registry: RegistryArgs,
    },
    /// List the tags of a repository
    Tags {
        /// The repository, such as mcr.microsoft.com/windows/nanoserver
        repository: ImageRef,
        /// Print a JSON array
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        registry: RegistryArgs,
    },
    /// Print the manifest of an image as the registry sends it
    Manifest {
        /// The image
        image: ImageRef,
        #[command(flatten)]
        registry: RegistryArgs,
    },
    /// List the repositories of a registry
    Catalog {
        /// The registry, such as mcr.microsoft.com
        registry: String,
        /// Print a JSON array
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        options: RegistryArgs,
    },
    /// List the images in the store
    Images {
        /// Print the images and the paths of their layers as JSON
        #[arg(long)]
        json: bool,
        #[command(flatten)]
        store: StoreArgs,
    },
    /// Take images off the list; `dkreg prune` then deletes their layers
    Rm {
        /// The images
        #[arg(required = true)]
        images: Vec<ImageRef>,
        #[command(flatten)]
        store: StoreArgs,
    },
    /// Delete layers that no image uses, and unfinished downloads
    Prune {
        /// Also remove the least recently used images until the store takes at
        /// most this much, such as 20GB
        #[arg(long, value_parser = parse_size)]
        max_size: Option<u64>,
        /// Also delete unpacked layers that no image uses. Stop the containers
        /// that use them first, and run as administrator
        #[cfg(windows)]
        #[arg(long)]
        extracted: bool,
        #[cfg(windows)]
        #[command(flatten)]
        layers: LayersArgs,
        #[command(flatten)]
        store: StoreArgs,
    },
}

#[derive(Args)]
struct PlatformArgs {
    /// The OS and CPU, such as windows/amd64 or linux/arm/v7 [default: this
    /// computer's]
    #[arg(long, value_parser = parse_platform)]
    platform: Option<Platform>,
    /// Take only this Windows build, such as 26100 for Windows Server 2025
    #[arg(long, value_name = "BUILD")]
    windows_build: Option<u32>,
}

impl PlatformArgs {
    fn platform(self) -> Platform {
        match (self.platform, self.windows_build) {
            (platform, None) => platform.unwrap_or_default(),
            (None, Some(build)) => Platform::windows_amd64().build(build),
            (Some(platform), Some(build)) => platform.build(build),
        }
    }
}

fn parse_platform(text: &str) -> std::result::Result<Platform, String> {
    let parts: Vec<_> = text.split('/').collect();
    match parts[..] {
        _ if parts.contains(&"") => Err("write it as os/architecture".into()),
        [os, architecture] => Ok(Platform::new(os, architecture)),
        [os, architecture, variant] => Ok(Platform::new(os, architecture).variant(variant)),
        _ => Err("write it as os/architecture".into()),
    }
}

#[derive(Args)]
struct StoreArgs {
    /// The folder of the store [default: the user's shared store]
    #[arg(long, env = "DKREG_STORE", value_name = "FOLDER")]
    store: Option<PathBuf>,
}

impl StoreArgs {
    fn open(self) -> Result<ImageStore> {
        match self.store {
            Some(folder) => ImageStore::open(folder),
            None => ImageStore::open_default(),
        }
    }
}

#[cfg(windows)]
#[derive(Args)]
struct LayersArgs {
    /// The folder of the unpacked layers [default: `layers` in the store]
    #[arg(long, env = "DKREG_LAYERS", value_name = "FOLDER")]
    layers: Option<PathBuf>,
}

#[cfg(windows)]
impl LayersArgs {
    fn open(self, store: &ImageStore) -> Result<hcs_rs::layers::LayerStore> {
        let folder = self.layers.unwrap_or_else(|| store.folder().join("layers"));
        extract::open(&folder)
    }
}

#[derive(Args)]
struct RegistryArgs {
    /// Use unencrypted HTTP, for a local registry
    #[arg(long)]
    plain_http: bool,
}

impl RegistryArgs {
    fn client(self, registry: &str) -> Result<Client> {
        // Not options, because other users can see a command's arguments.
        let variable = |name| std::env::var(name).ok().filter(|value| !value.is_empty());
        let credentials = match (
            variable("DKREG_TOKEN"),
            variable("DKREG_USER"),
            variable("DKREG_PASSWORD"),
        ) {
            (Some(token), ..) => Some(Credentials::token(token)),
            (None, Some(user), Some(password)) => Some(Credentials::basic(user, password)),
            _ => None,
        };
        let mut builder = Client::builder();
        if let Some(credentials) = credentials {
            builder = builder.credentials(registry, credentials);
        }
        if self.plain_http {
            builder = builder.plain_http(registry);
        }
        builder.build()
    }
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        // The reader of our output, such as `head`, has seen enough.
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            let mut source = std::error::Error::source(&error);
            while let Some(error) = source {
                source = error.source();
                // The message above ends with its direct source.
                if let Some(error) = source {
                    eprintln!("  caused by: {error}");
                }
            }
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<()> {
    match command {
        Command::Pull {
            image,
            platform,
            parallel,
            json,
            store,
            registry,
        } => {
            let client = registry.client(image.registry())?;
            let store = store.open()?;
            let progress = Progress::new();
            let pulled = client
                .pull(&image)
                .platform(platform.platform())
                .parallel(parallel)
                .progress(|layer, state| progress.update(layer, state))
                .to(&store);
            progress.finish();
            let pulled = pulled?;
            if json {
                return print_json(&describe(&pulled)?);
            }
            let layers = match pulled.layers().len() {
                1 => "1 layer".to_owned(),
                count => format!("{count} layers"),
            };
            print(format_args!(
                "{image}\n{}\n{} in {layers}, in {}\n",
                pulled.platform(),
                human(pulled.size()?),
                store.folder().display()
            ))
        }
        #[cfg(windows)]
        Command::Extract {
            image,
            windows_build,
            delete_downloads,
            json,
            layers,
            store,
            registry,
        } => {
            let client = registry.client(image.registry())?;
            let platform = match windows_build {
                Some(build) => Platform::host().build(build),
                None => Platform::host(),
            };
            let store = store.open()?;
            let layers = layers.open(&store)?;
            let extracted =
                extract::extract(&client, &image, platform, &store, &layers, delete_downloads)?;
            if json {
                print_json(&extracted.json()?)
            } else {
                extracted.print()
            }
        }
        Command::Tags {
            repository,
            json,
            registry,
        } => {
            let client = registry.client(repository.registry())?;
            print_list(&client.tags(&repository)?, json)
        }
        Command::Manifest { image, registry } => {
            let manifest = registry.client(image.registry())?.manifest(&image)?;
            print(format_args!("{}\n", String::from_utf8_lossy(&manifest.raw)))
        }
        Command::Catalog {
            registry,
            json,
            options,
        } => print_list(&options.client(&registry)?.catalog(&registry)?, json),
        Command::Images { json, store } => {
            let images = store.open()?.images()?;
            if json {
                let images = images.iter().map(describe).collect::<Result<Vec<_>>>()?;
                return print_json(&images.into());
            }
            for image in images {
                print(format_args!(
                    "{}\n  {}, {}, used {}\n  {}\n",
                    image.name(),
                    image.platform(),
                    human(image.size()?),
                    ago(image.last_used()?),
                    image.digest()
                ))?;
            }
            Ok(())
        }
        Command::Rm { images, store } => {
            let store = store.open()?;
            let mut missing = Vec::new();
            for image in images {
                if store.remove(&image)? {
                    print(format_args!("removed {image}\n"))?;
                } else {
                    missing.push(image.to_string());
                }
            }
            if missing.is_empty() {
                Ok(())
            } else {
                Err(Error::NotFound(format!(
                    "{} in the store",
                    missing.join(", ")
                )))
            }
        }
        Command::Prune {
            max_size,
            #[cfg(windows)]
            extracted,
            #[cfg(windows)]
            layers,
            store,
        } => {
            let store = store.open()?;
            let pruned = store.prune_to(max_size.unwrap_or(u64::MAX))?;
            for image in &pruned.images {
                print(format_args!(
                    "removed {} ({})\n",
                    image.name, image.platform
                ))?;
            }
            #[cfg(windows)]
            if extracted {
                extract::prune(&store, &layers.open(&store)?)?;
            }
            print(format_args!("freed {}\n", human(pruned.freed)))
        }
    }
}

fn print_list(items: &[String], json: bool) -> Result<()> {
    if json {
        return print_json(&items.into());
    }
    items
        .iter()
        .try_for_each(|item| print(format_args!("{item}\n")))
}

fn print_json(value: &serde_json::Value) -> Result<()> {
    print(format_args!("{value:#}\n"))
}

fn describe(image: &StoredImage) -> Result<serde_json::Value> {
    let mut layers = Vec::new();
    for layer in image.layers() {
        layers.push(json!({
            "digest": layer.digest(),
            "diffId": layer.diff_id(),
            "chainId": layer.chain_id(),
            "mediaType": layer.descriptor().media_type,
            "size": layer.descriptor().size,
            "path": layer.is_stored()?.then(|| layer.path()),
        }));
    }
    Ok(json!({
        "name": image.name().to_string(),
        "digest": image.digest(),
        "platform": image.platform(),
        "layers": layers,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_command_line_is_consistent() {
        <Cli as clap::CommandFactory>::command().debug_assert();
    }

    #[test]
    fn platforms() {
        let args = |platform: Option<&str>, windows_build| PlatformArgs {
            platform: platform.map(|p| parse_platform(p).unwrap()),
            windows_build,
        };
        let text = |args: PlatformArgs| args.platform().to_string();
        assert_eq!(text(args(Some("linux/arm/v7"), None)), "linux/arm/v7");
        assert_eq!(text(args(None, Some(1))), "windows/amd64 build 1");
        assert_eq!(
            text(args(Some("windows/arm64"), Some(1))),
            "windows/arm64 build 1"
        );
        for bad in ["", "linux", "linux/", "a/b/c/d"] {
            assert!(parse_platform(bad).is_err(), "{bad}");
        }
    }
}
