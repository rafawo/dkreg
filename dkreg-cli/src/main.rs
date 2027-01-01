// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! The `dkreg` command.

#[cfg(any(windows, test))]
mod claims;
#[cfg(windows)]
mod extract;
mod output;
mod size;

use std::{
    ffi::OsString,
    io::{IsTerminal, Write},
    path::PathBuf,
    process::ExitCode,
};

use clap::{Args, CommandFactory, Parser, Subcommand, error::ErrorKind};
use dkreg::{Client, Credentials, Error, ImageRef, ImageStore, Platform, Result, StoredImage};
use serde_json::json;

use output::{Progress, ago, clean, note, print};
use size::{human, parse_size};

const SIGN_IN: &str = "\
To sign in to a registry, set DKREG_USER and DKREG_PASSWORD, or DKREG_TOKEN. They
are sent only to the registry in the command and its token service. If you also
set DKREG_REGISTRY, they are sent only to that registry.";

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
        /// How many layers to download at the same time
        #[arg(long, default_value_t = 3)]
        parallel: usize,
        /// Unpack an image that is in the store, without asking the registry
        #[arg(long)]
        offline: bool,
        /// Delete the downloads once all layers are unpacked, to save disk space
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
        /// most this much, such as 20GB. Doesn't count unpacked layers
        #[arg(long, value_parser = parse_size)]
        max_size: Option<u64>,
        /// Also delete layers that `dkreg extract` unpacked and that no image
        /// uses. Stop the containers that use them first, and run as
        /// administrator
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
    fn platform(self) -> std::result::Result<Platform, &'static str> {
        match (self.platform, self.windows_build) {
            (platform, None) => Ok(platform.unwrap_or_default()),
            (None, Some(build)) if cfg!(windows) => Ok(Platform::host().build(build)),
            (None, Some(build)) => Ok(Platform::windows_amd64().build(build)),
            (Some(platform), Some(build)) if platform.to_string().starts_with("windows/") => {
                Ok(platform.build(build))
            }
            _ => Err("--windows-build needs a Windows platform"),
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

/// A folder from a variable. An empty one is as good as none, but not an empty
/// option, where it is more likely that a script forgot something.
fn folder_in(variable: &str) -> Option<PathBuf> {
    let folder = std::env::var_os(variable);
    folder.filter(|folder| !folder.is_empty()).map(Into::into)
}

#[derive(Args)]
struct StoreArgs {
    /// The folder of the store [env: DKREG_STORE] [default: the user's shared
    /// store]
    #[arg(long, value_name = "FOLDER")]
    store: Option<PathBuf>,
}

impl StoreArgs {
    fn open(self) -> Result<ImageStore> {
        match self.store.or_else(|| folder_in("DKREG_STORE")) {
            Some(folder) => ImageStore::open(folder),
            None => ImageStore::open_default(),
        }
    }
}

#[cfg(windows)]
#[derive(Args)]
struct LayersArgs {
    /// The folder of the unpacked layers [env: DKREG_LAYERS] [default: `layers`
    /// in the store]
    #[arg(long, value_name = "FOLDER")]
    layers: Option<PathBuf>,
}

#[cfg(windows)]
impl LayersArgs {
    fn open(self, store: &ImageStore) -> Result<hcs_rs::layers::LayerStore> {
        let folder = self.layers.or_else(|| folder_in("DKREG_LAYERS"));
        let folder = folder.unwrap_or_else(|| store.folder().join("layers"));
        extract::open(&folder)
    }
}

#[derive(Args)]
struct RegistryArgs {
    /// Use unencrypted HTTP, for a local registry
    #[arg(long)]
    plain_http: bool,
    /// Let the registry send your password to this token service on another
    /// host, such as https://gitlab.example.com
    #[arg(long, value_name = "URL")]
    token_service: Option<String>,
}

impl RegistryArgs {
    fn client(self, registry: &str) -> Result<Client> {
        let mut builder = Client::builder();
        // Not options, because other users can see a command's arguments.
        if let Some(credentials) = credentials(registry, |name| std::env::var_os(name))? {
            builder = builder.credentials(registry, credentials);
        }
        if let Some(service) = self.token_service {
            builder = builder.token_service(registry, &service);
        }
        if self.plain_http {
            builder = builder.plain_http(registry);
        }
        builder.build()
    }
}

/// An error of the command itself.
fn other(message: String) -> Error {
    Error::Io(std::io::Error::other(message))
}

/// Finds out how to sign in to a registry. Being anonymous by mistake is hard to
/// notice, so it fails if the variables make no sense.
fn credentials(
    registry: &str,
    variable: impl Fn(&str) -> Option<OsString>,
) -> Result<Option<Credentials>> {
    let variable = |name| {
        let value = variable(name).filter(|value| !value.is_empty());
        let value = value.map(OsString::into_string).transpose();
        value.map_err(|_| other(format!("{name} is not valid Unicode")))
    };
    let token = variable("DKREG_TOKEN")?;
    let (user, password) = (variable("DKREG_USER")?, variable("DKREG_PASSWORD")?);
    let credentials = match (token, user, password) {
        (None, None, None) => return Ok(None),
        (Some(token), None, None) => Credentials::token(token),
        (None, Some(user), Some(password)) => Credentials::basic(user, password),
        (None, ..) => {
            return Err(other(
                "set both DKREG_USER and DKREG_PASSWORD, or neither".into(),
            ));
        }
        (Some(_), ..) => {
            return Err(other(
                "set either DKREG_TOKEN, or DKREG_USER and DKREG_PASSWORD".into(),
            ));
        }
    };
    if let Some(only) = variable("DKREG_REGISTRY")? {
        // Parsed as part of a name, which knows that Docker Hub has several. But
        // a name like `harbor/a` is on Docker Hub, and `harbor` is not.
        let same = |registry: &str| -> Result<String> {
            let name: ImageRef = format!("{registry}/a").parse()?;
            let is_host = registry.contains(['.', ':']) || registry == "localhost";
            Ok(if is_host {
                name.registry().to_owned()
            } else {
                registry.to_ascii_lowercase()
            })
        };
        if same(only.as_str())? != same(registry)? {
            return Ok(None);
        }
    }
    Ok(Some(credentials))
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        // The reader of our output, such as `head`, has seen enough.
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::BrokenPipe => ExitCode::SUCCESS,
        Err(error) => {
            note(format_args!("error: {error}"));
            if let Error::UntrustedTokenService { service, .. } = &error {
                note(if service.starts_with("https://") {
                    format_args!("  if you trust that server, add --token-service with its address")
                } else {
                    format_args!("  only an https:// server can be allowed")
                });
            }
            let mut source = std::error::Error::source(&error);
            while let Some(error) = source {
                note(format_args!("  caused by: {error}"));
                source = error.source();
            }
            ExitCode::FAILURE
        }
    }
}

/// Explains a wrong combination of arguments, and ends the program.
fn usage<T>(result: std::result::Result<T, &str>) -> T {
    let refuse = |why| {
        let mut command = Cli::command();
        command.error(ErrorKind::ArgumentConflict, why).exit()
    };
    result.unwrap_or_else(refuse)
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
            let platform = usage(platform.platform());
            let client = registry.client(image.registry())?;
            let store = store.open()?;
            let progress = Progress::new();
            let pulled = client
                .pull(&image)
                .platform(platform)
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
                clean(pulled.platform()),
                human(pulled.size()?),
                store.folder().display()
            ))
        }
        #[cfg(windows)]
        Command::Extract {
            image,
            windows_build,
            parallel,
            offline,
            delete_downloads,
            json,
            layers,
            store,
            registry,
        } => {
            let platform = match windows_build {
                Some(build) => Platform::host().build(build),
                None => Platform::host(),
            };
            let store = store.open()?;
            let layers = layers.open(&store)?;
            let claims = claims::Claims::to_extract(layers.root(), store.folder())?;
            let image = if offline {
                let found = store.find(&image, &platform)?;
                let missing = || format!("{image} for {platform} in the store");
                found.ok_or_else(|| Error::NotFound(missing()))?
            } else {
                let client = registry.client(image.registry())?;
                let pull = client.pull(&image).platform(platform).parallel(parallel);
                extract::pull(pull, &store, &layers)?
            };
            let extracted = extract::unpack(image, &layers, &claims, delete_downloads)?;
            if json {
                print_json(&extracted.json()?)
            } else {
                print(format_args!("{}", extracted.text()))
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
            // Exactly these bytes have the image's digest.
            let mut output = std::io::stdout();
            output.write_all(&manifest.raw)?;
            if output.is_terminal() {
                output.write_all(b"\n")?;
            }
            Ok(output.flush()?)
        }
        Command::Catalog {
            registry,
            json,
            options,
        } => print_list(&options.client(&registry)?.catalog(&registry)?, json),
        Command::Images { json, store } => {
            let store = store.open()?;
            for image in store.damaged_images()? {
                note(format_args!(
                    "{image} is damaged; pull it again to repair it"
                ));
            }
            let images = store.images()?;
            if json {
                let images = images.iter().map(describe).collect::<Result<Vec<_>>>()?;
                return print_json(&images.into());
            }
            for image in images {
                print(format_args!(
                    "{}\n  {}, {}, used {}\n  {}\n",
                    image.name(),
                    clean(image.platform()),
                    human(image.size()?),
                    ago(image.last_used()?),
                    image.digest()
                ))?;
            }
            Ok(())
        }
        Command::Rm { images, store } => {
            let store = store.open()?;
            // Do all the work before printing, which can fail.
            let (mut removed, mut missing) = (String::new(), Vec::new());
            // Whether it is the same image to the store.
            let same = |a: &ImageRef, b: &ImageRef| {
                let tag = |image: &ImageRef| image.tag().map(str::to_owned);
                (a.registry(), a.repository(), a.digest())
                    == (b.registry(), b.repository(), b.digest())
                    && (a.digest().is_some() || tag(a) == tag(b))
            };
            let mut failed: Result<()> = Ok(());
            for (index, image) in images.iter().enumerate() {
                if images[..index].iter().any(|other| same(other, image)) {
                    continue;
                }
                match store.remove(image) {
                    Ok(true) => removed += &format!("removed {image}\n"),
                    Ok(false) => missing.push(image.to_string()),
                    Err(error) => {
                        failed = Err(error);
                        break;
                    }
                }
            }
            let printed = print(format_args!("{removed}"));
            failed?;
            if !missing.is_empty() {
                let missing = missing.join(", ");
                return Err(Error::NotFound(format!("{missing} in the store")));
            }
            printed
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
            // Do all the work before printing, which can fail.
            let mut text = String::new();
            for image in &pruned.images {
                text += &format!("removed {} ({})\n", image.name, clean(&image.platform));
            }
            for path in &pruned.kept {
                note(format_args!("could not delete {}", path.display()));
            }
            #[cfg_attr(not(windows), allow(unused_mut))]
            let mut failures = pruned.kept.len();
            #[cfg_attr(not(windows), allow(unused_mut))]
            let mut failed: Result<()> = Ok(());
            #[cfg(windows)]
            if extracted {
                let prune = || {
                    let layers = layers.open(&store)?;
                    let claims = claims::Claims::to_prune(layers.root(), store.folder())?;
                    extract::prune(&store, &layers, &claims)
                };
                match prune() {
                    Ok((removed, kept)) => {
                        text += &removed;
                        failures += kept;
                    }
                    Err(error) => failed = Err(error),
                }
            }
            let printed = print(format_args!("{text}freed {}\n", human(pruned.freed)));
            failed?;
            if failures > 0 {
                return Err(other(format!(
                    "{failures} files or layers could not be deleted"
                )));
            }
            printed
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
    // JSON allows some control characters that terminals react to.
    let mut text = String::new();
    for c in format!("{value:#}\n").chars() {
        match c {
            '\u{7f}'..='\u{9f}' => text += &format!("\\u{:04x}", u32::from(c)),
            c => text.push(c),
        }
    }
    print(format_args!("{text}"))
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
            "path": layer.is_stored()?.then(|| layer.path().to_string_lossy().into_owned()),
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
        let text = |args: PlatformArgs| args.platform().unwrap().to_string();
        assert_eq!(text(args(Some("linux/arm/v7"), None)), "linux/arm/v7");
        let host = text(args(None, Some(1)));
        assert!(host.starts_with("windows/") && host.ends_with(" build 1"));
        assert!(args(Some("linux/amd64"), Some(1)).platform().is_err());
        assert_eq!(
            text(args(Some("windows/arm64"), Some(1))),
            "windows/arm64 build 1"
        );
        for bad in ["", "linux", "linux/", "a/b/c/d"] {
            assert!(parse_platform(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn signing_in() {
        let sign_in = |variables: &[(&str, &str)]| {
            credentials("docker.io", |name| {
                let found = variables.iter().find(|(n, _)| *n == name);
                found.map(|(_, value)| value.into())
            })
        };
        let token = ("DKREG_TOKEN", "t");
        let (user, password) = (("DKREG_USER", "u"), ("DKREG_PASSWORD", "p"));
        assert!(sign_in(&[]).unwrap().is_none());
        assert!(sign_in(&[("DKREG_USER", "")]).unwrap().is_none());
        for good in [&[token][..], &[user, password]] {
            assert!(sign_in(good).unwrap().is_some());
        }
        for bad in [
            &[user][..],
            &[password],
            &[token, user],
            &[token, user, password],
        ] {
            assert!(sign_in(bad).is_err(), "{bad:?}");
        }
        let only = |registry| sign_in(&[token, ("DKREG_REGISTRY", registry)]);
        assert!(only("index.docker.io").unwrap().is_some());
        assert!(only("ghcr.io").unwrap().is_none());
        assert!(only("https://ghcr.io").is_err());
        assert!(only("harbor").unwrap().is_none());
    }
}
