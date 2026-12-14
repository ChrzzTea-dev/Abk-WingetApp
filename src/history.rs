//! Versionsverlauf (Timeline): Quelle 1 ist `CHANGELOG.md` (wird beim Build
//! in die App eingebettet), Quelle 2 sind die Releases auf GitHub (werden beim
//! Start online geladen). Neue Releases erscheinen dadurch automatisch im
//! Zeitstrahl, auch wenn diese App-Version sie noch gar nicht kennt.

use crate::updater::{self, ReleaseEntry};

/// Ein Eintrag im Zeitstrahl.
#[derive(Clone, Debug, PartialEq)]
pub struct HistoryEntry {
    pub version: String,
    pub date: String,
    pub changes: Vec<String>,
    /// Englische Fassung jeder Änderung (gleiche Reihenfolge wie `changes`).
    /// Leer, wenn es keine Übersetzung gibt - dann wird der deutsche Text gezeigt.
    pub changes_en: Vec<String>,
    /// `true`, wenn die Version nur von GitHub kommt (noch nicht in dieser App).
    pub online_only: bool,
    /// Download-Link (nur bei Online-Einträgen).
    pub download_url: String,
}

impl HistoryEntry {
    /// Änderungen in der gewünschten Sprache (Englisch fällt pro Zeile auf
    /// Deutsch zurück, wenn keine Übersetzung da ist).
    pub fn changes_in(&self, english: bool) -> Vec<&str> {
        self.changes
            .iter()
            .enumerate()
            .map(|(i, de)| match self.changes_en.get(i) {
                Some(en) if english && !en.is_empty() => en.as_str(),
                _ => de.as_str(),
            })
            .collect()
    }
}

/// Liest `CHANGELOG.md`. Format:
/// ```text
/// ## 0.6.1 - 2026-12-01
/// - Was sich geändert hat
///   EN: What changed
/// ```
/// Die `EN:`-Zeile ist optional und gehört zur Änderung direkt darüber.
/// Die neueste Version steht oben. Alles andere (z. B. `# Changelog`) wird ignoriert.
pub fn parse_changelog(text: &str) -> Vec<HistoryEntry> {
    let mut out: Vec<HistoryEntry> = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(head) = line.strip_prefix("## ") {
            let (version, date) = match head.split_once(" - ") {
                Some((v, d)) => (v, d),
                None => (head, ""),
            };
            out.push(HistoryEntry {
                version: version.trim().trim_matches(|c| c == '[' || c == ']').to_string(),
                date: date.trim().to_string(),
                changes: Vec::new(),
                changes_en: Vec::new(),
                online_only: false,
                download_url: String::new(),
            });
        } else if let Some(en) = line.strip_prefix("EN:") {
            if let Some(last) = out.last_mut() {
                if let Some(slot) = last.changes_en.last_mut() {
                    *slot = en.trim().to_string();
                }
            }
        } else if let Some(item) = line.strip_prefix("- ").or_else(|| line.strip_prefix("* ")) {
            if let Some(last) = out.last_mut() {
                last.changes.push(item.trim().to_string());
                last.changes_en.push(String::new());
            }
        }
    }
    out
}

/// Macht aus dem Beschreibungstext einer GitHub-Release Stichpunkte.
pub fn parse_release_notes(body: &str) -> Vec<String> {
    let items: Vec<String> = body
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.to_lowercase().contains("full changelog"))
        .map(|l| {
            l.trim_start_matches(|c| c == '-' || c == '*' || c == '•')
                .trim()
                .to_string()
        })
        .filter(|l| !l.is_empty())
        .collect();
    if items.is_empty() {
        vec!["(Auf GitHub ist keine Beschreibung für diese Version hinterlegt.)".to_string()]
    } else {
        items
    }
}

fn same_version(a: &str, b: &str) -> bool {
    match (updater::parse_version(a), updater::parse_version(b)) {
        (Some(mut x), Some(mut y)) => {
            let n = x.len().max(y.len());
            x.resize(n, 0);
            y.resize(n, 0);
            x == y
        }
        _ => a == b,
    }
}

/// Fügt GitHub-Releases, die in `local` fehlen, hinzu und sortiert alles
/// absteigend (neueste Version zuerst).
pub fn merge(mut local: Vec<HistoryEntry>, releases: &[ReleaseEntry]) -> Vec<HistoryEntry> {
    for r in releases {
        if local.iter().any(|e| same_version(&e.version, &r.version)) {
            continue;
        }
        local.push(HistoryEntry {
            version: r.version.clone(),
            date: r.date.clone(),
            changes: parse_release_notes(&r.notes),
            changes_en: Vec::new(),
            online_only: true,
            download_url: r.download_url.clone(),
        });
    }
    local.sort_by(|a, b| {
        let key = |e: &HistoryEntry| updater::parse_version(&e.version).unwrap_or_default();
        let (mut x, mut y) = (key(a), key(b));
        let n = x.len().max(y.len());
        x.resize(n, 0);
        y.resize(n, 0);
        y.cmp(&x)
    });
    local
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changelog_is_parsed() {
        let h =
            parse_changelog("# Changelog\n\n## 0.7.0 - 2026-12-01\n- Neu A\n- Neu B\n\n## 0.6.0 - 2026-11-03\n- Alt\n");
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].version, "0.7.0");
        assert_eq!(h[0].date, "2026-12-01");
        assert_eq!(h[0].changes, vec!["Neu A", "Neu B"]);
        assert_eq!(h[1].changes, vec!["Alt"]);
    }

    #[test]
    fn english_lines_belong_to_the_change_above() {
        let h = parse_changelog("## 0.7.0 - 2026-12-08\n- Neu A\n  EN: New A\n- Neu B\n");
        assert_eq!(h[0].changes, vec!["Neu A", "Neu B"]);
        assert_eq!(h[0].changes_in(true), vec!["New A", "Neu B"]);
        assert_eq!(h[0].changes_in(false), vec!["Neu A", "Neu B"]);
    }

    #[test]
    fn online_releases_are_merged_and_sorted() {
        let local = parse_changelog("## 0.6.0 - 2026-11-03\n- Alt\n## 0.5.0 - 2026-10-01\n- Älter\n");
        let rel = |v: &str, body: &str| ReleaseEntry {
            version: v.into(),
            date: "2026-12-01".into(),
            notes: body.into(),
            download_url: "https://x".into(),
            page_url: "https://y".into(),
        };
        let merged = merge(
            local,
            &[
                rel("0.6.0", "doppelt"),
                rel("0.10.0", "- Neu\n- Neu 2"),
                rel("0.6.1", ""),
            ],
        );
        let versions: Vec<_> = merged.iter().map(|e| e.version.as_str()).collect();
        assert_eq!(versions, ["0.10.0", "0.6.1", "0.6.0", "0.5.0"]);
        assert!(merged[0].online_only && !merged[2].online_only);
        assert_eq!(merged[0].changes, vec!["Neu", "Neu 2"]);
        assert_eq!(merged[2].changes, vec!["Alt"]); // lokaler Eintrag bleibt unverändert
    }

    /// Verhindert, dass man vergisst, CHANGELOG.md zu ergänzen.
    #[test]
    fn changelog_top_entry_matches_cargo_version() {
        let h = parse_changelog(include_str!("CHANGELOG.md"));
        assert_eq!(
            h.first().map(|e| e.version.as_str()),
            Some(env!("CARGO_PKG_VERSION")),
            "Oberster Eintrag in CHANGELOG.md muss die Version aus Cargo.toml sein"
        );
    }
}
