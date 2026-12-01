//! Update-Prüfung: Lädt bei jedem Programmstart die Release-Liste von GitHub.
//! Daraus entstehen (1) der Hinweis "Neue Version verfügbar" und (2) neue
//! Einträge im Zeitstrahl. Bei Fehlern/ohne Internet bleibt alles still.
//!
//! Die Abfrage läuft über `curl` (ist in Windows 10/11 enthalten), damit keine
//! zusätzliche Bibliothek nötig ist.

use serde::Deserialize;
use std::process::{Command, Stdio};

/// GitHub-Repository im Format "benutzer/repository", z. B. "max/abk-wingetapp".
/// Solange hier nichts steht, wird nie nach Updates gesucht.
pub const GITHUB_REPO: &str = "ChrzzTea-dev/Abk-WingetApp";

/// Eine veröffentlichte Version auf GitHub.
#[derive(Clone, Debug, PartialEq)]
pub struct ReleaseEntry {
    pub version: String,
    /// Veröffentlichungsdatum "JJJJ-MM-TT".
    pub date: String,
    /// Beschreibung (Änderungen) der Release auf GitHub.
    pub notes: String,
    /// Direkter Download (Installer/ZIP), sonst die Release-Seite.
    pub download_url: String,
    /// Release-Seite auf GitHub.
    pub page_url: String,
}

/// Eine verfügbare neuere Version (identisch mit dem Release-Eintrag).
pub type UpdateInfo = ReleaseEntry;

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<Asset>,
}

#[derive(Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

/// "v0.6.1" -> [0, 6, 1]. `None`, wenn keine Zahl erkennbar ist.
pub fn parse_version(text: &str) -> Option<Vec<u64>> {
    // Alles vor der ersten Ziffer ignorieren ("v0.6.1", "v.0.6.1", "Version 0.6.1").
    let parts: Vec<u64> = text
        .trim()
        .trim_start_matches(|c: char| !c.is_ascii_digit())
        .split('.')
        .map_while(|p| {
            let digits: String = p.chars().take_while(char::is_ascii_digit).collect();
            digits.parse().ok()
        })
        .collect();
    (!parts.is_empty()).then_some(parts)
}

/// Ist `remote` neuer als `local`? (fehlende Stellen zählen als 0)
pub fn is_newer(remote: &str, local: &str) -> bool {
    let (Some(mut r), Some(mut l)) = (parse_version(remote), parse_version(local)) else {
        return false;
    };
    let len = r.len().max(l.len());
    r.resize(len, 0);
    l.resize(len, 0);
    r > l
}

/// Lädt alle veröffentlichten Releases (neueste 30) von GitHub.
pub fn fetch_releases(repo: &str) -> Result<Vec<ReleaseEntry>, String> {
    let url = format!("https://api.github.com/repos/{repo}/releases?per_page=30");
    let mut cmd = Command::new("curl");
    cmd.args([
        "-s",
        "-S",
        "-f",
        "-L",
        "--max-time",
        "10",
        "-H",
        "User-Agent: Abk-WingetApp",
        "-H",
        "Accept: application/vnd.github+json",
        &url,
    ])
    .stdin(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let output = cmd.output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    parse_releases(&String::from_utf8_lossy(&output.stdout))
}

fn to_entry(release: Release) -> ReleaseEntry {
    let wanted = [".exe", ".msi", ".zip"];
    let download_url = release
        .assets
        .iter()
        .find(|a| wanted.iter().any(|ext| a.name.to_lowercase().ends_with(ext)))
        .or_else(|| release.assets.first())
        .map(|a| a.browser_download_url.clone())
        .unwrap_or_else(|| release.html_url.clone());
    ReleaseEntry {
        version: release
            .tag_name
            .trim_start_matches(|c: char| !c.is_ascii_digit())
            .to_string(),
        date: release
            .published_at
            .map(|d| d.chars().take(10).collect())
            .unwrap_or_default(),
        download_url,
        page_url: release.html_url,
        notes: release.body.unwrap_or_default(),
    }
}

/// Entwürfe und Vorab-Versionen werden übersprungen.
fn parse_releases(json: &str) -> Result<Vec<ReleaseEntry>, String> {
    let list: Vec<Release> = serde_json::from_str(json).map_err(|e| e.to_string())?;
    Ok(list
        .into_iter()
        .filter(|r| !r.draft && !r.prerelease)
        .map(to_entry)
        .collect())
}

/// Die höchste Version in `releases`, falls sie neuer als `current_version` ist.
pub fn newest_if_newer(releases: &[ReleaseEntry], current_version: &str) -> Option<ReleaseEntry> {
    releases
        .iter()
        .filter(|r| is_newer(&r.version, current_version))
        .max_by(|a, b| {
            let key = |r: &ReleaseEntry| parse_version(&r.version).unwrap_or_default();
            let (mut x, mut y) = (key(a), key(b));
            let n = x.len().max(y.len());
            x.resize(n, 0);
            y.resize(n, 0);
            x.cmp(&y)
        })
        .cloned()
}

/// Blockiert kurz - in einem Hintergrund-Thread aufrufen. Leer ohne Internet
/// oder solange `GITHUB_REPO` nicht gesetzt ist.
pub fn load_releases() -> Vec<ReleaseEntry> {
    if GITHUB_REPO.is_empty() {
        return Vec::new();
    }
    fetch_releases(GITHUB_REPO).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_are_compared_numerically() {
        assert!(is_newer("0.6.1", "0.6.0"));
        assert!(is_newer("v0.10.0", "0.9.9"));
        assert!(is_newer("v.0.6.1", "0.6.0")); // Tippfehler im Tag ("v.0.6.1")
        assert!(is_newer("1.0", "0.6.0"));
        assert!(!is_newer("0.6.0", "0.6.0"));
        assert!(!is_newer("0.6.0.0", "0.6"));
        assert!(!is_newer("0.5.4", "0.6.0"));
        assert!(!is_newer("kaputt", "0.6.0"));
    }

    #[test]
    fn release_list_is_parsed() {
        let json = r#"[
          {"tag_name":"v0.7.0","html_url":"https://h/7","published_at":"2026-12-01T10:00:00Z","body":"- Neu",
           "assets":[{"name":"notes.txt","browser_download_url":"https://x/notes.txt"},
                     {"name":"Setup.exe","browser_download_url":"https://x/Setup.exe"}]},
          {"tag_name":"v0.8.0-rc1","html_url":"https://h/8","prerelease":true},
          {"tag_name":"v0.9.0","html_url":"https://h/9","draft":true},
          {"tag_name":"0.6.0","html_url":"https://h/6"}]"#;
        let list = parse_releases(json).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].version, "0.7.0");
        assert_eq!(list[0].date, "2026-12-01");
        assert_eq!(list[0].notes, "- Neu");
        assert_eq!(list[0].download_url, "https://x/Setup.exe");
        assert_eq!(list[1].download_url, "https://h/6");
        assert_eq!(newest_if_newer(&list, "0.6.0").unwrap().version, "0.7.0");
        assert!(newest_if_newer(&list, "0.7.0").is_none());
    }
}
