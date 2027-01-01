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

use std::process::{Command, Output, Stdio};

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
            .env_remove("DKREG_REGISTRY")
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
    let sent = s.fake.state.lock().unwrap().manifests["1"].clone();
    assert_eq!(manifest.as_bytes(), sent);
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

#[test]
fn does_the_work_even_if_nobody_reads_the_output() {
    let s = Setup::new();
    s.fake.add_image(Some("2"), "10.0.26100.1", &[b"base"]);
    let without_reader = |args: &str| {
        let mut command = s.command(args);
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        drop(child.stdout.take());
        let output = child.wait_with_output().unwrap();
        assert!(output.status.success(), "{output:?}");
    };
    s.run(PULL);
    s.run(&PULL.replace("a:1", "a:2"));
    without_reader("rm REG/a:1 REG/a:2");
    assert_eq!(s.run("images"), "");
    without_reader("prune");
    assert!(s.run("prune").contains("freed 0 B"));
}

#[test]
fn removes_an_image_that_is_named_twice() {
    let s = Setup::new();
    s.run(PULL);
    assert_eq!(s.run("rm REG/a:1 REG/a:1").matches("removed").count(), 1);
}

#[test]
fn refuses_arguments_that_make_no_sense() {
    let s = Setup::new();
    for args in [
        "pull --platform linux/amd64 --windows-build 1 a.b/c",
        "prune --max-size 20",
        "pull a.b/c d",
    ] {
        let output = s.command(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{args}: {output:?}");
    }
    let mut command = s.command(PULL);
    let output = command.env("DKREG_USER", "user").output().unwrap();
    assert!(error(output).contains("DKREG_PASSWORD"));
}

#[test]
fn says_how_to_allow_a_token_service() {
    let s = Setup::new();
    {
        let mut state = s.fake.state.lock().unwrap();
        state.token = Some("abc".into());
        state.realm = Some("https://127.0.0.1:1/token".into());
    }
    let run = |args: &str| {
        let mut command = s.command(args);
        let command = command.env("DKREG_USER", "u").env("DKREG_PASSWORD", "p");
        error(command.output().unwrap())
    };
    let text = run("tags --plain-http REG/a");
    assert!(
        text.contains("https://127.0.0.1:1") && text.contains("--token-service"),
        "{text}"
    );
    let text = run("tags --plain-http --token-service https://127.0.0.1:1 REG/a");
    assert!(text.contains("network error"), "{text}");
}

#[test]
fn a_password_for_this_computer_does_not_go_to_the_proxy() {
    let s = Setup::new();
    {
        let mut state = s.fake.state.lock().unwrap();
        state.token = Some("abc".into());
        state.login = Some("Basic dXNlcjpwYXNz".into()); // user:pass
    }
    // Another registry plays the proxy.
    let proxy = Fake::start();
    let mut command = s.command("tags --plain-http REG/a");
    command
        .env("DKREG_USER", "user")
        .env("DKREG_PASSWORD", "pass");
    for variable in ["NO_PROXY", "no_proxy"] {
        command.env_remove(variable);
    }
    for variable in ["HTTP_PROXY", "http_proxy", "ALL_PROXY"] {
        command.env(variable, format!("http://{}", proxy.address));
    }
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(proxy.state.lock().unwrap().registry.is_empty());
}

#[test]
fn an_empty_option_is_a_mistake() {
    let s = Setup::new();
    s.run(PULL);
    let mut command = s.command("prune --max-size 0 --store");
    let output = command.arg("").output().unwrap();
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(!s.run("images").is_empty());
}

#[test]
fn an_empty_variable_is_as_good_as_none() {
    let s = Setup::new();
    let mut command = s.command("images");
    let output = command
        .env("DKREG_STORE", "")
        .env("HOME", s.store.path())
        .env("LOCALAPPDATA", s.store.path())
        .env_remove("XDG_DATA_HOME")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert!(std::fs::read_dir(s.store.path()).unwrap().count() > 0);
}
