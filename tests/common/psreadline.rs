//! What a test checks of PSReadLine in a PowerShell it types into: that it is loaded, that the shell can make the
//! named mutex its history needs, and that it printed no error. The including test types the commands through its
//! own console.
#![allow(dead_code)]

/// A command that prints one of two markers, success first. The command builds each marker from two halves, so the
/// echo of the typed line does not show it.
pub struct Probe {
    pub command: &'static str,
    pub markers: [&'static str; 2],
}

/// The shell can make a named mutex. PSReadLine makes one for its history and fails at every prompt without it.
pub const NAMED_MUTEX: Probe = Probe {
    command: "try { [void][Threading.Mutex]::new($false, 'sbprobe' + $PID); Write-Output ('mutex' + '-ok') } \
              catch { Write-Output ('mutex' + '-failed ' + $_.Exception.GetType().Name) }",
    markers: ["mutex-ok", "mutex-failed"],
};

/// PSReadLine is loaded, so a transcript in which [`error_shown`] finds nothing is one PSReadLine read. The module's
/// name is split as well: [`error_shown`] takes any text naming it for an error.
pub const LOADED: Probe = Probe {
    command: "if (Get-Module ('PSRead' + 'Line')) { Write-Output ('readline' + '-loaded') } \
              else { Write-Output ('readline' + '-absent') }",
    markers: ["readline-loaded", "readline-absent"],
};

/// `text`, what a console showed, holds an error PSReadLine printed: the crash report of a prompt it failed, the
/// error of a history file it could not write (a shell whose profile is not the account's own), or any other text
/// naming it.
pub fn error_shown(text: &str) -> bool {
    [
        "Oops, something went wrong",
        "Error reading or writing history file",
        "PSReadLine",
    ]
    .iter()
    .any(|needle| text.contains(needle))
}
