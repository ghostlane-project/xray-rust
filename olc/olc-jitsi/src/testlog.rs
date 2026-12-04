// Copyright 2026 The Ghostlane Project contributors.
// SPDX-License-Identifier: Apache-2.0

//! Taking the engine log in a test. The sink and the verbosity are the
//! process's, so one test holds them at a time ([`LOG_LOCK`]).

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// One test at a time owns the log sink.
pub(crate) static LOG_LOCK: Mutex<()> = Mutex::new(());

/// Owns the sink until it is dropped: the lines of this thread are taken (debug ones too
/// when `verbose`), and the sink and verbosity are put back.
pub(crate) struct Capture {
    _turn: MutexGuard<'static, ()>,
    lines: Arc<Mutex<Vec<String>>>,
}

impl Capture {
    /// Takes the log.
    pub(crate) fn start(verbose: bool) -> Self {
        let turn = LOG_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let lines: Arc<Mutex<Vec<String>>> = Arc::default();
        let l2 = lines.clone();
        // Only the lines of the thread that took the log: a test on a
        // current-thread runtime runs every task of its session there, so
        // the lines of tests running beside it are not its own.
        let me = std::thread::current().id();
        olc_net::log::set_sink(Some(Arc::new(move |l: &str| {
            if std::thread::current().id() == me {
                l2.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(l.to_owned());
            }
        })));
        olc_net::log::set_verbose(verbose);
        Self { _turn: turn, lines }
    }

    /// The lines so far.
    pub(crate) fn lines(&self) -> Vec<String> {
        self.lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        olc_net::log::set_sink(None);
        olc_net::log::set_verbose(false);
    }
}

/// Runs `f` with the log lines taken.
pub(crate) fn capture<T>(f: impl FnOnce() -> T) -> (T, Vec<String>) {
    let c = Capture::start(false);
    let out = f();
    let lines = c.lines();
    (out, lines)
}
