//! Liest die Tabellen-Ausgaben von winget (`list`, `search`, `upgrade`).

use crate::winget::{is_noise_line, visible_part};

// Ein Paket-Eintrag, wie er aus `winget list` / `winget search` geparst wird.
#[derive(Clone, Default)]
pub(crate) struct PackageItem {
    pub(crate) name: String,
    pub(crate) id: String,
    pub(crate) version: String,
    pub(crate) source: String,
}

// Ein einzelnes Update, das winget für ein installiertes Programm gefunden hat.
// Wird aus der Textausgabe von `winget upgrade` geparst.
#[derive(Clone, Default)]
pub(crate) struct UpgradeItem {
    pub(crate) name: String,
    pub(crate) id: String,
    pub(crate) installed_version: String,
    pub(crate) available_version: String,
    #[allow(dead_code)] // wird geparst, aktuell aber nicht angezeigt
    pub(crate) source: String,
    pub(crate) selected: bool,
}
/// Alle angehakt -> alle ab, sonst (keins oder ein Teil) -> alle an.
pub(crate) fn toggle_all(items: &mut [UpgradeItem]) {
    let all = !items.is_empty() && items.iter().all(|i| i.selected);
    items.iter_mut().for_each(|i| i.selected = !all);
}

/// Trennlinie unter dem Tabellenkopf (nur Bindestriche, mindestens drei).
pub(crate) fn is_separator_line(line: &str) -> bool {
    line.len() >= 3 && line.chars().all(|c| c == '-')
}

/// Anzeige-Breite eines Zeichens in der Konsole, so wie winget sie beim
/// Ausrichten der Tabellen zählt: ostasiatische Schriftzeichen und Emoji
/// belegen zwei Spalten, kombinierende Zeichen keine, alles andere eine.
pub(crate) fn char_width(c: char) -> usize {
    let cp = c as u32;
    if (0x0300..=0x036F).contains(&cp)
        || (0x200B..=0x200F).contains(&cp)
        || (0x20D0..=0x20FF).contains(&cp)
        || cp == 0xFE0F
    {
        return 0;
    }
    let wide = (0x1100..=0x115F).contains(&cp)
        || (0x2E80..=0x303E).contains(&cp)
        || (0x3041..=0x33FF).contains(&cp)
        || (0x3400..=0x4DBF).contains(&cp)
        || (0x4E00..=0x9FFF).contains(&cp)
        || (0xA000..=0xA4CF).contains(&cp)
        || (0xAC00..=0xD7A3).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFE30..=0xFE4F).contains(&cp)
        || (0xFF00..=0xFF60).contains(&cp)
        || (0xFFE0..=0xFFE6).contains(&cp)
        || (0x1F300..=0x1F64F).contains(&cp)
        || (0x1F900..=0x1F9FF).contains(&cp)
        || (0x20000..=0x3FFFD).contains(&cp);
    if wide {
        2
    } else {
        1
    }
}

/// Spaltenanfänge (in Anzeige-Spalten) aus der Kopfzeile: Jedes Wort der
/// Kopfzeile ("Name", "ID", "Version", "Verfügbar", "Quelle") beginnt genau
/// dort, wo auch die Werte seiner Spalte beginnen.
pub(crate) fn header_columns(header: &str) -> Vec<usize> {
    let mut starts = Vec::new();
    let mut col = 0usize;
    let mut prev_space = true;
    for c in header.chars() {
        let is_space = c == ' ';
        if !is_space && prev_space {
            starts.push(col);
        }
        prev_space = is_space;
        col += char_width(c);
    }
    starts
}

/// Schneidet eine Datenzeile an den festen Spaltenanfängen auseinander.
///
/// winget richtet alle Spalten bündig aus; füllt ein Wert seine Spalte ganz
/// aus, steht davor nur EIN Leerzeichen (z. B. bei
/// "Microsoft Visual C++ … - 14.50.35719 Microsoft.VCRedist.2015+.x64").
/// Deshalb wird nach Position geschnitten statt nach Leerzeichen.
///
/// `None`, wenn die Zeile nicht zur Tabelle passt: Vor jeder Spaltengrenze,
/// die die Zeile erreicht, muss ein Leerzeichen stehen. Fußzeilen wie
/// "3 Aktualisierungen verfügbar." laufen mitten im Wort über eine Grenze.
pub(crate) fn slice_columns(line: &str, starts: &[usize]) -> Option<Vec<String>> {
    let mut fields = vec![String::new(); starts.len()];
    let mut col = 0usize;
    let mut idx = 0usize;
    let mut prev_space = true;
    for c in line.chars() {
        while idx + 1 < starts.len() && col >= starts[idx + 1] {
            if !prev_space {
                return None;
            }
            idx += 1;
        }
        fields[idx].push(c);
        prev_space = c == ' ';
        col += char_width(c);
    }
    Some(fields.into_iter().map(|f| f.trim().to_string()).collect())
}

/// Ist das eine brauchbare Paket-Id in einer Tabellenzeile? winget-Ids haben
/// keine Leerzeichen; nur lokale Einträge (`ARP\...`, `MSIX\...`) dürfen
/// welche enthalten, weil sie aus Registry-Schlüsseln stammen.
pub(crate) fn plausible_table_id(id: &str) -> bool {
    !id.is_empty() && (!id.chars().any(char::is_whitespace) || id.starts_with("ARP\\") || id.starts_with("MSIX\\"))
}

/// Zerlegt die Textausgabe von winget in Datenzeilen (je eine Liste von Spalten).
///
/// Sprachunabhängig: Der Tabellenkopf ist die Zeile direkt über der
/// Trennlinie `-----`. Aus ihm werden die Spaltenanfänge gelesen, danach wird
/// jede Zeile genau an diesen Positionen geschnitten. Mehrere Tabellen in
/// einer Ausgabe (z. B. "Pakete, die explizites Targeting erfordern") werden
/// jeweils mit ihrem eigenen Kopf gelesen.
pub(crate) fn table_rows(stdout: &str) -> Vec<Vec<String>> {
    let lines: Vec<&str> = stdout
        .lines()
        .map(|line| visible_part(line).trim_end())
        .filter(|line| !line.trim().is_empty() && !is_noise_line(line))
        .collect();

    let mut rows = Vec::new();
    let mut starts: Option<Vec<usize>> = None;
    for (i, line) in lines.iter().enumerate() {
        if is_separator_line(line.trim()) {
            continue;
        }
        // Kopfzeile = die Zeile direkt über der Trennlinie.
        if lines.get(i + 1).is_some_and(|next| is_separator_line(next.trim())) {
            let cols = header_columns(line);
            starts = (cols.len() >= 3).then_some(cols);
            continue;
        }
        match &starts {
            Some(starts) => {
                if let Some(cols) = slice_columns(line, starts) {
                    rows.push(cols);
                } else {
                    // Notlösung, falls eine Zeile Zeichen enthält, deren Breite
                    // anders gezählt wird: alte Trennung an Doppel-Leerzeichen,
                    // aber nur wenn das Ergebnis vollständig und plausibel ist.
                    let cols = split_columns(line.trim());
                    if cols.len() >= starts.len().saturating_sub(1)
                        && cols.get(1).is_some_and(|id| plausible_table_id(id))
                    {
                        rows.push(cols);
                    }
                }
            }
            None => {
                // Ohne Trennlinie (sehr alte winget-Versionen): alte Logik.
                let line = line.trim();
                if line.starts_with("Name") && (line.contains("Id") || line.contains("ID")) {
                    continue;
                }
                if line.contains("  ") {
                    rows.push(split_columns(line));
                }
            }
        }
    }
    rows
}

/// Parst die Tabellen-Textausgabe von `winget upgrade` in eine Liste einzelner Pakete.
pub(crate) fn parse_upgrade_output(stdout: &str) -> Vec<UpgradeItem> {
    table_rows(stdout)
        .into_iter()
        .filter(|cols| {
            cols.len() >= 4
                && !cols[0].is_empty()
                && plausible_table_id(&cols[1])
                && !cols[2].is_empty()
                && !cols[3].is_empty()
        })
        .map(|cols| UpgradeItem {
            name: cols[0].clone(),
            id: cols[1].clone(),
            installed_version: cols[2].clone(),
            available_version: cols[3].clone(),
            source: cols.get(4).cloned().unwrap_or_default(),
            selected: false,
        })
        .collect()
}

pub(crate) const SEARCH_PAGE_SIZE: usize = 50;
pub(crate) const INSTALL_PAGE_SIZE: usize = 10;

/// Parst Tabellen-Ausgaben wie `winget list` oder `winget search` in eine Liste von `PackageItem`s.
pub(crate) fn parse_package_table(stdout: &str) -> Vec<PackageItem> {
    let mut items: Vec<PackageItem> = table_rows(stdout)
        .into_iter()
        .filter(|cols| cols.len() >= 3 && !cols[0].is_empty() && plausible_table_id(&cols[1]))
        .map(|cols| PackageItem {
            name: cols[0].clone(),
            id: cols[1].clone(),
            version: cols[2].clone(),
            source: cols.last().cloned().unwrap_or_default(),
        })
        .collect();
    items.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    items
}

/// Sieht der Text wie eine winget-Paket-Id aus (z. B. `Git.Git`)? Einträge, die
/// nur lokal über die Systemsteuerung (`ARP\...`) oder als Store-Paket
/// (`MSIX\...`) bekannt sind, lassen sich nicht per Id installieren.
#[allow(dead_code)] // wird in den Tests benutzt (früher Export/Import)
pub(crate) fn is_package_id(text: &str) -> bool {
    !text.is_empty()
        && text.contains('.')
        && !text.chars().any(char::is_whitespace)
        && !text.starts_with("ARP\\")
        && !text.starts_with("MSIX\\")
}

pub(crate) fn split_columns(line: &str) -> Vec<String> {
    let mut cols = Vec::new();
    let mut current = String::new();
    let mut space_run = 0usize;

    for c in line.chars() {
        if c == ' ' {
            space_run += 1;
            current.push(c);
        } else {
            if space_run >= 2 {
                let trimmed = current.trim().to_string();
                if !trimmed.is_empty() {
                    cols.push(trimmed);
                }
                current.clear();
            }
            space_run = 0;
            current.push(c);
        }
    }
    let trimmed = current.trim().to_string();
    if !trimmed.is_empty() {
        cols.push(trimmed);
    }
    cols
}
