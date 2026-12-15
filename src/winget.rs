//! winget aufrufen und seine Ausgabe aufbereiten, plus die Liste der Befehle.

use std::process::{Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError, TryLockError};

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

/// Damit nie zwei Änderungen gleichzeitig laufen (hier am PC und ferngesteuert):
/// Installieren, Aktualisieren und Deinstallieren warten aufeinander. Reine
/// Abfragen (Liste, Suche) brauchen die Sperre nicht.
static CHANGE_LOCK: Mutex<()> = Mutex::new(());

/// Wartet, bis keine andere Änderung mehr läuft. `on_wait` wird einmal
/// aufgerufen, falls gewartet werden muss. Die Sperre gilt, bis der
/// Rückgabewert freigegeben wird.
pub(crate) fn change_lock(on_wait: impl FnOnce()) -> MutexGuard<'static, ()> {
    match CHANGE_LOCK.try_lock() {
        Ok(guard) => return guard,
        Err(TryLockError::Poisoned(e)) => return e.into_inner(),
        Err(TryLockError::WouldBlock) => {}
    }
    on_wait();
    CHANGE_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    #[test]
    fn changes_wait_for_each_other() {
        static WAITED: AtomicBool = AtomicBool::new(false);
        static SECOND_RUNS: AtomicBool = AtomicBool::new(false);
        let first = change_lock(|| {});
        let second = std::thread::spawn(|| {
            let _guard = change_lock(|| WAITED.store(true, Ordering::SeqCst));
            SECOND_RUNS.store(true, Ordering::SeqCst);
        });
        while !WAITED.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(!SECOND_RUNS.load(Ordering::SeqCst));
        drop(first);
        second.join().unwrap();
        assert!(SECOND_RUNS.load(Ordering::SeqCst));
    }
}
