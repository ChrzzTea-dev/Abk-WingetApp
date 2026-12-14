//! Autostart mit Administratorrechten über die Windows-Aufgabenplanung.

use std::process::{Command, Stdio};

use crate::protocol;
use crate::winget::combine_output;

// ---------------------------------------------------------------------------
// Autostart mit Administratorrechten (Windows-Aufgabenplanung)
// ---------------------------------------------------------------------------
//
// Viele Updates (z. B. Visual C++, .NET) brauchen Administratorrechte. Läuft
// die App ohne sie, zeigt Windows am Ziel-PC bei jedem solchen Update eine
// UAC-Abfrage, die jemand anklicken muss. Diese Abfrage kann (und darf) ein
// Programm nicht selbst wegklicken. Die Lösung: Die App wird einmalig als
// geplante Aufgabe "bei Anmeldung, mit höchsten Rechten" eingetragen. Dafür
// ist GENAU EINE UAC-Bestätigung nötig - danach startet die App bei jeder
// Anmeldung mit Administratorrechten, und Updates laufen ohne jeden Klick.

/// Name der geplanten Aufgabe in der Windows-Aufgabenplanung.
pub(crate) const AUTOSTART_TASK: &str = "Abk-WingetApp";

/// Ergebnisse aus den Hintergrund-Threads rund um den Autostart.
pub(crate) enum AutostartEvent {
    /// Ergebnis der Prüfung beim Programmstart: Ist die Aufgabe eingerichtet?
    Status(bool),
    /// Einrichten fertig.
    Installed(Result<(), String>),
    /// Entfernen fertig.
    Removed(Result<(), String>),
}

/// Kein Konsolenfenster für Hilfsprogramme (schtasks, PowerShell).
pub(crate) fn hidden(cmd: &mut Command) -> &mut Command {
    cmd.stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    cmd
}

/// Base64 (Standard-Alphabet mit Auffüllung) - für PowerShell -EncodedCommand.
pub(crate) fn base64(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// PowerShell-Skript als `-EncodedCommand` (Base64 von UTF-16LE). So gibt es
/// keine Probleme mit Anführungszeichen oder Leerzeichen in Pfaden.
pub(crate) fn ps_encode(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64(&bytes)
}

/// Text als PowerShell-Zeichenkette in einfachen Anführungszeichen.
pub(crate) fn ps_quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

/// Ist die Aufgabe in der Aufgabenplanung eingetragen?
pub(crate) fn autostart_task_exists() -> bool {
    cfg!(windows)
        && hidden(Command::new("schtasks").args(["/Query", "/TN", AUTOSTART_TASK]))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
}

/// Startet ein (kodiertes) Skript per UAC-Abfrage mit Administratorrechten.
/// Bricht der Benutzer ab, endet es mit Code 1223 (ERROR_CANCELLED).
pub(crate) fn elevate_script(inner_encoded: &str) -> String {
    format!(
        "try {{ $p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -WindowStyle Hidden \
         -Wait -PassThru -ErrorAction Stop -ArgumentList '-NoProfile','-NonInteractive',\
         '-ExecutionPolicy','Bypass','-EncodedCommand','{inner_encoded}'; exit $p.ExitCode }} \
         catch {{ exit 1223 }}"
    )
}

/// Skript, das die geplante Aufgabe anlegt (läuft mit Administratorrechten).
pub(crate) fn autostart_install_script(exe: &str, user: &str) -> String {
    format!(
        "$ErrorActionPreference = 'Stop'\n\
         try {{\n\
           $exe = {exe}\n\
           $user = {user}\n\
           $action = New-ScheduledTaskAction -Execute $exe -WorkingDirectory (Split-Path -Parent $exe)\n\
           $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user\n\
           $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Highest\n\
           $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)\n\
           Register-ScheduledTask -TaskName {task} -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null\n\
           exit 0\n\
         }} catch {{ exit 2 }}\n",
        exe = ps_quote(exe),
        user = ps_quote(user),
        task = ps_quote(AUTOSTART_TASK),
    )
}

/// Skript, das die geplante Aufgabe wieder entfernt.
pub(crate) fn autostart_remove_script() -> String {
    format!(
        "try {{ Unregister-ScheduledTask -TaskName {} -Confirm:$false -ErrorAction Stop; exit 0 }} \
         catch {{ exit 2 }}",
        ps_quote(AUTOSTART_TASK)
    )
}

/// Führt ein PowerShell-Skript mit Administratorrechten aus: direkt, wenn die
/// App schon als Administrator läuft, sonst über EINE UAC-Abfrage.
pub(crate) fn run_elevated_powershell(script: &str) -> Result<(), String> {
    if !cfg!(windows) {
        return Err("Nur unter Windows verfügbar.".into());
    }
    let inner = ps_encode(script);
    let output = if protocol::is_elevated() {
        hidden(&mut Command::new("powershell.exe"))
            .args(["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"])
            .args(["-EncodedCommand", &inner])
            .output()
    } else {
        hidden(&mut Command::new("powershell.exe"))
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-EncodedCommand",
                &ps_encode(&elevate_script(&inner)),
            ])
            .output()
    };
    match output {
        Ok(o) if o.status.success() => Ok(()),
        Ok(o) if o.status.code() == Some(1223) => Err("Die Windows-Abfrage (UAC) wurde abgebrochen.".into()),
        Ok(o) => Err(format!(
            "Einrichten fehlgeschlagen (Code {}). {}",
            o.status.code().map_or("?".to_string(), |c| c.to_string()),
            combine_output(&o).trim()
        )),
        Err(e) => Err(format!("PowerShell konnte nicht gestartet werden: {e}")),
    }
}

/// Richtet den Autostart mit Administratorrechten für den angemeldeten
/// Benutzer ein (bei Anmeldung, ohne Zeitlimit, auch im Akkubetrieb).
pub(crate) fn install_autostart() -> Result<(), String> {
    let exe = std::env::current_exe()
        .map_err(|e| format!("Programmpfad nicht gefunden: {e}"))?
        .to_string_lossy()
        .into_owned();
    // Der Benutzer, der die App gerade benutzt - auch wenn die UAC-Abfrage mit
    // einem anderen Administrator-Konto bestätigt wird.
    let domain = std::env::var("USERDOMAIN")
        .or_else(|_| std::env::var("COMPUTERNAME"))
        .unwrap_or_default();
    let user = std::env::var("USERNAME").map_err(|_| "Benutzername nicht gefunden.".to_string())?;
    let user = if domain.is_empty() {
        user
    } else {
        format!("{domain}\\{user}")
    };
    let result = run_elevated_powershell(&autostart_install_script(&exe, &user));
    // Gegenprobe: Gibt es die Aufgabe jetzt?
    match result {
        Ok(()) | Err(_) if autostart_task_exists() => Ok(()),
        Ok(()) => Err("Die Aufgabe wurde nicht angelegt.".into()),
        Err(e) => Err(e),
    }
}

/// Entfernt den Autostart wieder (braucht ebenfalls eine UAC-Bestätigung).
pub(crate) fn remove_autostart() -> Result<(), String> {
    let result = run_elevated_powershell(&autostart_remove_script());
    match result {
        Ok(()) | Err(_) if !autostart_task_exists() => Ok(()),
        Ok(()) => Err("Die Aufgabe konnte nicht entfernt werden.".into()),
        Err(e) => Err(e),
    }
}

/// Startet die App über die Aufgabe neu - dann mit Administratorrechten und
/// ohne UAC-Abfrage.
pub(crate) fn run_autostart_task() -> Result<(), String> {
    match hidden(Command::new("schtasks").args(["/Run", "/TN", AUTOSTART_TASK]))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("schtasks meldet Code {:?}", s.code())),
        Err(e) => Err(e.to_string()),
    }
}
