//! The one way the agent's process ends.
//!
//! The agent has several threads that end the process. Every end goes through [`end_process`]; the first
//! caller in is the only one that ends the process, so two threads are never inside the process's exit at once.
//!
//! What the agent must keep until the process is gone lives here as well (see [`hold_until_end`]).

use std::sync::{Mutex, Once};

static ENDING: Ending = Ending::new();

/// Keep `held` until the process is gone, past the end of every function that owns it. The agent's
/// session slot and user lock go here: a successor waits on them, and must not get them while this
/// agent is still ending (its connections finish, its listener closes). The system releases them
/// with the process; [`end_process`] drops nothing held here.
pub fn hold_until_end(held: impl Send + 'static) {
    ENDING.hold_until_end(held);
}

/// End the process with `code`. The first caller ends it; a caller that comes while that is in
/// progress waits for it, and the process is gone before that wait is over.
pub fn end_process(code: i32) -> ! {
    ENDING.end(|| std::process::exit(code));
    unreachable!("the process has ended")
}

struct Ending {
    once: Once,
    /// What is kept until the system releases it with the process; never dropped.
    held: Mutex<Vec<Box<dyn Send>>>,
}

impl Ending {
    const fn new() -> Self {
        Self {
            once: Once::new(),
            held: Mutex::new(Vec::new()),
        }
    }

    fn hold_until_end(&self, held: impl Send + 'static) {
        self.held.lock().unwrap_or_else(|e| e.into_inner()).push(Box::new(held));
    }

    /// Run `leave`, if no caller has begun to; otherwise wait until the one that did has finished.
    fn end(&self, leave: impl FnOnce()) {
        self.once.call_once(leave);
    }
}

#[cfg(test)]
#[path = "ending_tests.rs"]
mod ending_tests;
