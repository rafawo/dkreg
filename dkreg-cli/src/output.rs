// Copyright (c) 2020-2026 Rafael Alcaraz Mercado. All rights reserved.
// Licensed under the Apache License, Version 2.0
// <LICENSE-APACHE or http://www.apache.org/licenses/LICENSE-2.0> or the MIT license
// <LICENSE-MIT or http://opensource.org/licenses/MIT>, at your option.
// All files in the project carrying such notice may not be copied, modified, or distributed
// except according to those terms.
// THE SOURCE CODE IS AVAILABLE UNDER THE ABOVE CHOSEN LICENSE "AS IS", WITH NO WARRANTIES.

use std::{
    collections::HashMap,
    fmt,
    io::{IsTerminal, Write},
    sync::{Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime},
};

use dkreg::{Digest, Layer, LayerProgress};

use crate::size::human;

/// Like `print!`, but gives an error back when the output is closed.
pub fn print(text: fmt::Arguments) -> dkreg::Result<()> {
    Ok(std::io::stdout().write_fmt(text)?)
}

/// Text from a registry or a file, without the characters that could change what
/// the terminal shows.
pub fn clean(text: impl fmt::Display) -> String {
    let text = text.to_string();
    text.replace(|c: char| c.is_control(), "?")
}

/// Tells the user what is going on, on standard error.
pub fn note(text: fmt::Arguments) {
    // Errors can have several lines, and names of files in an image.
    let text = text.to_string();
    let text: Vec<_> = text.lines().map(clean).collect();
    let text = text.join("\n");
    // Nothing useful can be done if standard error is closed.
    let _ = writeln!(std::io::stderr(), "{text}");
}

/// How long ago something was.
pub fn ago(time: Option<SystemTime>) -> String {
    let Some(time) = time else {
        return "at an unknown time".into();
    };
    let seconds = time.elapsed().unwrap_or_default().as_secs();
    let (count, unit) = match seconds {
        0..60 => return "just now".into(),
        60..3600 => (seconds / 60, "minute"),
        3600..86400 => (seconds / 3600, "hour"),
        _ => (seconds / 86400, "day"),
    };
    format!("{count} {unit}{} ago", if count == 1 { "" } else { "s" })
}

/// Shows a pull on standard error: one line that updates itself on a terminal,
/// and otherwise a line per finished layer.
pub struct Progress {
    terminal: bool,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// Downloaded and total bytes of each layer being downloaded.
    layers: HashMap<Digest, (u64, u64)>,
    drawn: Option<Instant>,
    /// How many characters the line that updates itself has.
    width: usize,
}

impl Progress {
    pub fn new() -> Self {
        Self {
            terminal: std::io::stderr().is_terminal(),
            state: Mutex::default(),
        }
    }

    pub fn update(&self, layer: &Layer, progress: LayerProgress) {
        let size = layer.descriptor().size;
        let mut state = self.lock();
        let message = match progress {
            LayerProgress::Queued => {
                state.layers.insert(layer.digest(), (0, size));
                return;
            }
            LayerProgress::Downloading(bytes) => {
                state.layers.insert(layer.digest(), (bytes, size));
                let due = |drawn: Instant| drawn.elapsed() > Duration::from_millis(100);
                if self.terminal && state.drawn.is_none_or(due) {
                    state.drawn = Some(Instant::now());
                    self.draw(&mut state);
                }
                return;
            }
            LayerProgress::AlreadyStored => {
                // The line is only about downloads.
                if let Some((0, _)) = state.layers.get(&layer.digest()) {
                    state.layers.remove(&layer.digest());
                }
                "already stored"
            }
            LayerProgress::Waiting => "waiting for another download of it",
            LayerProgress::Done => "downloaded",
            _ => return,
        };
        self.clear(&mut state);
        let short = &layer.digest().hex()[..12];
        note(format_args!("{short} {} {message}", human(size)));
    }

    /// Removes the line that updates itself.
    pub fn finish(&self) {
        self.clear(&mut self.lock());
    }

    fn draw(&self, state: &mut State) {
        let line = summary(state.layers.values().copied());
        // Spaces instead of an escape sequence, which older Windows consoles
        // don't know.
        let width = state.width;
        let _ = write!(std::io::stderr(), "\r{line:width$}");
        state.width = line.len();
    }

    fn clear(&self, state: &mut State) {
        let width = std::mem::take(&mut state.width);
        if width > 0 {
            let _ = write!(std::io::stderr(), "\r{:width$}\r", "");
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// How much of all layers is there. The sizes come from the registry, so they
/// can be anything.
fn summary(layers: impl Iterator<Item = (u64, u64)>) -> String {
    let (done, total) = layers.fold((0u64, 0u64), |sum, layer| {
        (sum.0.saturating_add(layer.0), sum.1.saturating_add(layer.1))
    });
    let percent = u128::from(done) * 100 / u128::from(total.max(1));
    format!("{percent}% {} of {}", human(done), human(total))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summaries() {
        let text = |layers: &[(u64, u64)]| summary(layers.iter().copied());
        assert_eq!(text(&[(500, 1000), (0, 1000)]), "25% 500 B of 2.00 KB");
        assert_eq!(text(&[]), "0% 0 B of 0 B");
        assert!(text(&[(u64::MAX, u64::MAX), (1, 1)]).starts_with("100% "));
    }

    #[test]
    fn control_characters_are_replaced() {
        assert_eq!(clean("a\u{1b}[2Jb\n"), "a?[2Jb?");
    }

    #[test]
    fn times() {
        let before = |seconds| ago(Some(SystemTime::now() - Duration::from_secs(seconds)));
        assert_eq!(before(5), "just now");
        assert_eq!(before(60), "1 minute ago");
        assert_eq!(before(7300), "2 hours ago");
        assert_eq!(before(90000), "1 day ago");
        assert_eq!(ago(None), "at an unknown time");
    }
}
