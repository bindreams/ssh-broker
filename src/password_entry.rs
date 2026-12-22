//! The state machine behind the password prompt: console key events in, one finished step out.
//!
//! Pure and host-testable. The console reader (`console_prompt`) feeds it key records; nothing here
//! logs or formats the text, and the echo is a star per character.

use crate::consent_entry::ERASE;
use crate::secret::SecretUnits;
use crate::vtinput::{KeyEntry, KeyEvent, LineKey};

/// A finished password. Holds the text until dropped (which wipes it); no `Clone`, and `Debug`
/// shows no content.
pub struct Password(SecretUnits);

impl Password {
    pub fn as_wide(&self) -> &[u16] {
        self.0.as_units()
    }

    /// Call `f` with a NUL-terminated copy that is wiped before this returns.
    pub fn with_nul<R>(&self, f: impl FnOnce(&[u16]) -> R) -> R {
        self.0.with_nul(f)
    }
}

impl std::fmt::Debug for Password {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Password(..)")
    }
}

const STAR: &str = "*";

/// How many characters fit after a cursor in `column` (from 0) of a line `width` columns wide. The last column stays
/// free, as a character in it can already move the cursor to the next line: a cursor in it has room for none.
pub fn room_after(width: i16, column: i16) -> usize {
    (i32::from(width) - i32::from(column) - 1).max(0) as usize
}

/// What one record of the console's input did.
#[derive(Debug)]
pub enum Step {
    Continue,
    /// A character was typed or erased. Write this to the console: a star per character typed, or the erase of the
    /// stars removed; nothing for characters past those shown.
    Echo(String),
    /// The console may have another width now, and the line another room for stars.
    Resized,
    Done(ReadOutcome),
}

/// How the read of a password ended.
#[derive(Debug)]
pub enum ReadOutcome {
    Submit(Password),
    /// Enter with nothing typed.
    Empty,
    Cancel,
}

#[derive(Debug, Default)]
pub struct PasswordEntry {
    text: SecretUnits,
    /// How many stars are shown at most.
    echo_limit: usize,
}

impl PasswordEntry {
    /// An entry that shows nothing until [`PasswordEntry::show_up_to`] says how much there is room for.
    pub fn new() -> Self {
        Self::default()
    }

    /// Show a star for each of the first `limit` characters. What is typed past them is part of the password and is
    /// not shown: a line that wraps cannot be erased in every terminal. Returns the stars of what is typed so far, for
    /// a line that shows none yet.
    pub fn show_up_to(&mut self, limit: usize) -> String {
        self.echo_limit = limit;
        STAR.repeat(self.stars())
    }

    /// How many characters are typed.
    pub fn typed(&self) -> usize {
        self.text.scalars()
    }

    fn stars(&self) -> usize {
        self.typed().min(self.echo_limit)
    }

    /// Apply one key event. A submit moves the text out; a cancel wipes it. Either leaves the
    /// entry empty and usable. A character or Backspace acts `repeat_count` times (the console
    /// merges a repeated key-down into one record); Enter and Ctrl+C or Ctrl+D act once.
    pub fn key(&mut self, k: &KeyEvent) -> Step {
        let (typed, before) = (self.typed(), self.stars());
        match k.line_key() {
            LineKey::Text { unit, count } => {
                for _ in 0..count {
                    self.text.push(unit);
                }
            }
            LineKey::Erase { count } => {
                for _ in 0..count {
                    self.text.pop_scalar();
                }
            }
            LineKey::Enter => {
                if self.text.as_units().is_empty() {
                    return Step::Done(ReadOutcome::Empty);
                }
                return Step::Done(ReadOutcome::Submit(Password(std::mem::take(&mut self.text))));
            }
            LineKey::Cancel => {
                self.text.wipe();
                return Step::Done(ReadOutcome::Cancel);
            }
            LineKey::Other => {}
        }
        let after = self.stars();
        match after.cmp(&before) {
            std::cmp::Ordering::Greater => Step::Echo(STAR.repeat(after - before)),
            std::cmp::Ordering::Less => Step::Echo(ERASE.repeat(before - after)),
            std::cmp::Ordering::Equal if self.typed() != typed => Step::Echo(String::new()),
            std::cmp::Ordering::Equal => Step::Continue,
        }
    }

    /// The whole store, for tests.
    #[doc(hidden)]
    pub fn backing(&self) -> &[u16] {
        self.text.backing()
    }
}

impl KeyEntry for PasswordEntry {
    type Step = Step;

    fn key(&mut self, k: &KeyEvent) -> Step {
        PasswordEntry::key(self, k)
    }

    fn finishes_step(step: &Step) -> bool {
        !matches!(step, Step::Continue)
    }

    /// A password read is never stopped from outside (its callers pass a stop that is never true); if it were, it is
    /// a cancel.
    fn stopped() -> Step {
        Step::Done(ReadOutcome::Cancel)
    }

    fn resized() -> Step {
        Step::Resized
    }
}

#[cfg(test)]
#[path = "password_entry_tests.rs"]
mod password_entry_tests;
