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

/// Tells the user what is going on, on standard error.
pub fn note(text: fmt::Arguments) {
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
            LayerProgress::Downloading(bytes) => {
                state.layers.insert(layer.digest(), (bytes, size));
                let due = |drawn: Instant| drawn.elapsed() > Duration::from_millis(100);
                if self.terminal && state.drawn.is_none_or(due) {
                    state.drawn = Some(Instant::now());
                    self.draw(&state);
                }
                return;
            }
            LayerProgress::AlreadyStored => "already stored",
            LayerProgress::Done => "downloaded",
            _ => return,
        };
        self.clear(&state);
        let short = &layer.digest().hex()[..12];
        note(format_args!("{short} {} {message}", human(size)));
    }

    /// Removes the line that updates itself.
    pub fn finish(&self) {
        self.clear(&self.lock());
    }

    fn draw(&self, state: &State) {
        let layers = state.layers.values();
        let (done, total) = layers.fold((0, 0), |sum, layer| (sum.0 + layer.0, sum.1 + layer.1));
        let percent = done * 100 / total.max(1);
        let (done, total) = (human(done), human(total));
        let _ = write!(std::io::stderr(), "\r\x1b[K{percent}% {done} of {total}");
    }

    fn clear(&self, state: &State) {
        if self.terminal && state.drawn.is_some() {
            let _ = write!(std::io::stderr(), "\r\x1b[K");
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }
}
