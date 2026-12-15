//! Haupt-PCs, denen dieser PC dauerhaft vertraut ("Immer erlauben").
//!
//! Erkannt wird ein Haupt-PC am Fingerabdruck seines Zertifikats, nicht am
//! Namen (den kann jeder frei wählen). Den Verbindungscode braucht er trotzdem.

use serde::{Deserialize, Serialize};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct TrustedPc {
    pub fingerprint: String,
    pub name: String,
}

#[derive(Default)]
pub struct TrustStore {
    /// `None` = nur im Speicher.
    path: Option<PathBuf>,
    list: Mutex<Vec<TrustedPc>>,
}

impl TrustStore {
    pub fn default_path() -> Option<PathBuf> {
        crate::protocol::app_data_dir().map(|d| d.join("erlaubte-haupt-pcs.json"))
    }

    /// Fehlt die Datei oder ist sie unlesbar, wird niemandem vertraut - dann
    /// wird einfach wieder nachgefragt.
    pub fn load(path: Option<&Path>) -> Self {
        let list = path
            .and_then(|p| std::fs::read_to_string(p).ok())
            .and_then(|text| serde_json::from_str(&text).ok())
            .unwrap_or_default();
        Self {
            path: path.map(Path::to_path_buf),
            list: Mutex::new(list),
        }
    }

    pub fn list(&self) -> Vec<TrustedPc> {
        self.list.lock().unwrap().clone()
    }

    pub fn contains(&self, fingerprint: &str) -> bool {
        self.list.lock().unwrap().iter().any(|t| t.fingerprint == fingerprint)
    }

    pub fn add(&self, fingerprint: &str, name: &str) -> io::Result<()> {
        let mut list = self.list.lock().unwrap();
        list.retain(|t| t.fingerprint != fingerprint);
        list.push(TrustedPc {
            fingerprint: fingerprint.to_string(),
            name: name.to_string(),
        });
        self.save(&list)
    }

    /// Entzieht die Erlaubnis. Gilt sofort, auch wenn das Speichern scheitert.
    pub fn remove(&self, fingerprint: &str) -> io::Result<()> {
        let mut list = self.list.lock().unwrap();
        list.retain(|t| t.fingerprint != fingerprint);
        self.save(&list)
    }

    fn save(&self, list: &[TrustedPc]) -> io::Result<()> {
        let Some(path) = &self.path else { return Ok(()) };
        let text = serde_json::to_string_pretty(list).map_err(io::Error::other)?;
        crate::settings::write_atomic(path, &text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trust_is_kept_and_can_be_revoked() {
        let dir = std::env::temp_dir().join(format!("abk-trust-{}", std::process::id()));
        let path = dir.join("erlaubt.json");
        let store = TrustStore::load(Some(&path));
        store.add("aa", "HAUPT-PC").unwrap();
        store.add("aa", "NEUER-NAME").unwrap();
        let again = TrustStore::load(Some(&path));
        assert!(again.contains("aa") && !again.contains("bb"));
        assert_eq!(again.list().len(), 1);
        again.remove("aa").unwrap();
        assert!(TrustStore::load(Some(&path)).list().is_empty());
        // Kaputte Datei: niemandem vertrauen.
        std::fs::write(&path, "kaputt").unwrap();
        assert!(TrustStore::load(Some(&path)).list().is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
