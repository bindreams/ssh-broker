//! What a test checks of PSReadLine in a PowerShell it types into: that it is loaded, that the shell can make the
//! named mutex its history needs, and that it printed no crash report. The including test types the commands through
//! its own console.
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

/// PSReadLine is loaded, so a transcript in which [`crashed`] finds nothing is one PSReadLine read.
pub const LOADED: Probe = Probe {
    command: "if (Get-Module PSReadLine) { Write-Output ('readline' + '-loaded') } \
              else { Write-Output ('readline' + '-absent') }",
    markers: ["readline-loaded", "readline-absent"],
};

/// `text`, what a console showed, holds the crash report PSReadLine prints at a prompt it fails. Its other messages
/// are no crash: a plain shell, whose profile is the default one, cannot write its history file and says so once.
pub fn crashed(text: &str) -> bool {
    text.contains("Oops, something went wrong")
}
