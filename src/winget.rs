//! winget aufrufen und seine Ausgabe aufbereiten, plus die Liste der Befehle.

use std::process::{Command, Stdio};

use crate::agent;

/// Baut einen winget-Aufruf: ohne aufblitzendes Konsolenfenster (Windows)
/// und ohne Eingabe, damit winget nie auf eine Rückfrage wartet.
pub(crate) fn winget() -> Command {
    let mut cmd = Command::new("winget");
    cmd.stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}
/// Fügt stdout und stderr eines winget-Aufrufs zu einem Text zusammen.
pub(crate) fn combine_output(output: &std::process::Output) -> String {
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    let err = String::from_utf8_lossy(&output.stderr);
    if !err.is_empty() {
        if !text.is_empty() {
            text.push('\n');
        }
        text.push_str(&err);
    }
    text
}

/// winget überschreibt Fortschrittsanzeigen per `\r` - sichtbar ist nur das
/// letzte Segment einer Zeile.
pub(crate) fn visible_part(line: &str) -> &str {
    line.rsplit('\r').find(|s| !s.trim().is_empty()).unwrap_or("")
}

/// Zeilen, die nur Spinner oder Fortschrittsbalken enthalten.
pub(crate) fn is_noise_line(line: &str) -> bool {
    let t = line.trim();
    matches!(t, "-" | "\\" | "|" | "/") || agent::is_progress_line(t)
}
