//! Einstellungen, die einen Neustart überleben
//! (`%APPDATA%\WingetApp\einstellungen.json`).

use std::io;
use std::path::{Path, PathBuf};

use eframe::egui::Color32;
use serde::{Deserialize, Serialize};

use crate::app::WingetApp;
use crate::i18n::Language;
use crate::protocol::app_data_dir;
use crate::theme::{Background, DEFAULT_ACCENT};

/// Alles, was gespeichert wird. Fehlende Felder (ältere Datei) bekommen den
/// Standardwert.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Settings {
    dark_mode: bool,
    accent_color: [u8; 3],
    english: bool,
    aero_background: bool,
    animate_background: bool,
    console_open: bool,
    /// Fernzugriff auf diesen PC erlaubt?
    pub(crate) allow_remote: bool,
}

impl Default for Settings {
    fn default() -> Self {
        let [r, g, b, _] = DEFAULT_ACCENT.to_array();
        Self {
            dark_mode: false,
            accent_color: [r, g, b],
            english: false,
            aero_background: false,
            animate_background: true,
            console_open: true,
            allow_remote: true,
        }
    }
}

fn settings_path() -> Option<PathBuf> {
    app_data_dir().map(|d| d.join("einstellungen.json"))
}

impl Settings {
    /// Aktueller Stand der App.
    fn of(app: &WingetApp) -> Self {
        let [r, g, b, _] = app.accent_color.to_array();
        Self {
            dark_mode: app.dark_mode,
            accent_color: [r, g, b],
            english: app.language == Language::En,
            aero_background: app.background == Background::Aero,
            animate_background: app.animate_background,
            console_open: app.console_open,
            allow_remote: app.allow_remote,
        }
    }

    fn apply(&self, app: &mut WingetApp) {
        let [r, g, b] = self.accent_color;
        app.set_theme(self.dark_mode);
        app.accent_color = Color32::from_rgb(r, g, b);
        app.language = if self.english { Language::En } else { Language::De };
        app.background = if self.aero_background {
            Background::Aero
        } else {
            Background::Clean
        };
        app.animate_background = self.animate_background;
        app.console_open = self.console_open;
        app.allow_remote = self.allow_remote;
    }

    /// Liest die Datei. Fehlt sie (erster Start), gelten die Standardwerte.
    /// Ist sie unlesbar, bleibt der Fernzugriff vorsichtshalber AUS: Er könnte
    /// bewusst ausgeschaltet gewesen sein.
    fn load(path: &Path) -> Result<Self, Self> {
        let unreadable = || Self {
            allow_remote: false,
            ..Self::default()
        };
        match std::fs::read_to_string(path) {
            Ok(text) => serde_json::from_str(&text).map_err(|_| unreadable()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(_) => Err(unreadable()),
        }
    }

    fn save(&self, path: &Path) -> io::Result<()> {
        let text = serde_json::to_string_pretty(self).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_atomic(path, &text)
    }
}

/// Schreibt erst eine Nebendatei und benennt sie dann um. So bleibt die alte
/// Datei heil, falls der PC mitten im Schreiben ausgeht.
pub(crate) fn write_atomic(path: &Path, text: &str) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)
}

impl WingetApp {
    /// Beim Start: gespeicherte Einstellungen übernehmen.
    pub(crate) fn load_settings(&mut self) {
        let Some(path) = settings_path() else { return };
        match Settings::load(&path) {
            Ok(settings) => settings.apply(self),
            Err(settings) => {
                settings.apply(self);
                self.note(
                    "⚠ Die Einstellungen waren nicht lesbar und wurden zurückgesetzt. Der Fernzugriff ist \
                     sicherheitshalber aus (Remote -> Dieser PC).",
                    "⚠ The settings could not be read and were reset. Remote access is off to be safe \
                     (Remote -> This PC).",
                );
            }
        }
        self.saved_settings = Some(Settings::of(self));
    }

    /// Pro Frame: speichert, sobald sich etwas geändert hat. Ohne vorheriges
    /// `load_settings` (Tests) wird nie etwas geschrieben.
    pub(crate) fn save_settings_if_changed(&mut self) {
        let now = Settings::of(self);
        if self.saved_settings.as_ref().map_or(true, |saved| *saved == now) {
            return;
        }
        if let Some(Err(e)) = settings_path().map(|path| now.save(&path)) {
            self.terminal_lines.push(crate::i18n::pick(
                self.language,
                format!("⚠ Die Einstellungen konnten nicht gespeichert werden: {e}"),
                format!("⚠ The settings could not be saved: {e}"),
            ));
        }
        // Auch nach einem Fehler merken, sonst käme die Meldung in jedem Frame.
        self.saved_settings = Some(now);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_survive_save_and_load() {
        let dir = std::env::temp_dir().join(format!("winget-settings-{}", std::process::id()));
        let path = dir.join("einstellungen.json");
        assert_eq!(Settings::load(&path), Ok(Settings::default()), "erster Start");

        let mut app = WingetApp::default();
        app.set_theme(true);
        app.language = Language::En;
        app.allow_remote = false;
        let saved = Settings::of(&app);
        saved.save(&path).unwrap();
        saved.save(&path).unwrap(); // Überschreiben klappt auch

        let mut fresh = WingetApp::default();
        assert!(fresh.allow_remote);
        Settings::load(&path).unwrap().apply(&mut fresh);
        assert!(fresh.dark_mode && !fresh.allow_remote);
        assert!(fresh.language == Language::En);

        // Ältere Datei ohne alle Felder.
        std::fs::write(&path, "{\"dark_mode\":true}").unwrap();
        let old = Settings::load(&path).unwrap();
        assert!(old.dark_mode && old.allow_remote);

        // Kaputte Datei: Fernzugriff bleibt aus.
        std::fs::write(&path, "kaputt").unwrap();
        assert!(!Settings::load(&path).unwrap_err().allow_remote);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
