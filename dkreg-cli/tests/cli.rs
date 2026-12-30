// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

//! Runs the command against a fake registry.

#[path = "../../dkreg/tests/fake/mod.rs"]
mod fake;

use std::process::{Command, Output};

use dkreg::Digest;
use fake::Fake;

struct Setup {
    fake: Fake,
    store: tempfile::TempDir,
}

impl Setup {
    fn new() -> Self {
        let fake = Fake::start();
        fake.add_image(Some("1"), "10.0.26100.1", &[b"base", b"update"]);
        let store = tempfile::tempdir().unwrap();
        Setup { fake, store }
    }

    fn command(&self, args: &str) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_dkreg"));
        command
            .args(args.replace("REG", &self.fake.address).split(' '))
            .env("DKREG_STORE", self.store.path())
            .env_remove("DKREG_USER")
            .env_remove("DKREG_PASSWORD")
            .env_remove("DKREG_TOKEN");
        command
    }

    fn run(&self, args: &str) -> String {
        let output = self.command(args).output().unwrap();
        assert!(output.status.success(), "{args}: {output:?}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn fails(&self, args: &str) -> String {
        error(self.command(args).output().unwrap())
    }
}

fn error(output: Output) -> String {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    String::from_utf8(output.stderr).unwrap()
}

const PULL: &str = "pull --plain-http --windows-build 26100 REG/a:1";

#[test]
fn pulls_lists_and_cleans_up() {
    let s = Setup::new();
    let output = s.command(PULL).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(text.contains("windows/amd64 10.0.26100.1"), "{text}");
    assert!(text.contains("10 B in 2 layers"), "{text}");
    let progress = String::from_utf8(output.stderr).unwrap();
    assert_eq!(progress.matches("downloaded").count(), 2, "{progress}");

    let name = format!("{}/a:1", s.fake.address);
    assert!(s.run("images").contains(&name));
    assert!(s.run("prune").contains("freed 0 B"));
    assert!(s.run("rm REG/a:1").contains(&name));
    assert_eq!(s.run("images"), "");
    assert!(s.fails("rm REG/a:1").contains("not found"));
    assert!(!s.run("prune").contains("freed 0 B"));
}

#[test]
fn json_has_the_layer_files() {
    let s = Setup::new();
    let pulled = s.run(&format!("{PULL} --json"));
    let pulled: serde_json::Value = serde_json::from_str(&pulled).unwrap();
    let path = pulled["layers"][0]["path"].as_str().unwrap();
    assert_eq!(std::fs::read(path).unwrap(), b"base");
    let diff_id = Digest::of(b"tar of base").to_string();
    assert_eq!(pulled["layers"][0]["diffId"], diff_id);
    let images: serde_json::Value = serde_json::from_str(&s.run("images --json")).unwrap();
    assert_eq!(images, serde_json::json!([pulled]));
}

#[test]
fn prunes_to_a_size() {
    let s = Setup::new();
    s.run(PULL);
    assert!(s.run("prune --max-size 1GB").contains("freed 0 B"));
    let text = s.run("prune --max-size 0");
    assert!(text.contains("removed"), "{text}");
    assert_eq!(s.run("images"), "");
}

#[test]
fn reads_the_registry() {
    let s = Setup::new();
    assert_eq!(s.run("tags --plain-http REG/a"), "1\n2\n3\n");
    assert_eq!(s.run("catalog --plain-http REG"), "a\nb/c\n");
    let json = s.run("tags --plain-http --json REG/a");
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json, serde_json::json!(["1", "2", "3"]));
    let manifest = s.run("manifest --plain-http REG/a:1");
    assert!(dkreg::Manifest::parse(manifest.as_bytes()).is_ok());
}

#[test]
fn signs_in_from_the_environment() {
    let s = Setup::new();
    {
        let mut state = s.fake.state.lock().unwrap();
        state.token = Some("abc".into());
        state.login = Some("Basic dXNlcjpwYXNz".into()); // user:pass
    }
    assert!(s.fails(PULL).contains("access denied"));
    let run = |variables: &[(&str, &str)]| {
        let mut command = s.command(PULL);
        command.envs(variables.iter().copied()).output().unwrap()
    };
    assert!(
        run(&[("DKREG_USER", "user"), ("DKREG_PASSWORD", "pass")])
            .status
            .success()
    );
    assert!(run(&[("DKREG_TOKEN", "abc")]).status.success());
    assert!(error(run(&[("DKREG_TOKEN", "wrong")])).contains("access denied"));
}

#[test]
fn explains_what_went_wrong() {
    let s = Setup::new();
    let text = s.fails("pull --plain-http --platform linux/amd64 REG/a:1");
    assert!(
        text.contains("it has: windows/amd64 10.0.26100.1"),
        "{text}"
    );
    let output = s.command("pull https://a.b/c").output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    let text = String::from_utf8(output.stderr).unwrap();
    assert!(text.contains("leave out the http"), "{text}");
}
