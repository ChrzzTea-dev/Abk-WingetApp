//! Sprache der Oberfläche (Deutsch / Englisch).

// GUI-Sprache (Einstellungen -> Darstellung). Deckt bewusst nur einen Teil
// der Oberfläche ab (Grundlage für spätere, vollständigere Übersetzung).
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Language {
    De,
    En,
}

/// Wählt je nach GUI-Sprache den deutschen oder den englischen Text.
pub(crate) fn pick<T>(lang: Language, de: T, en: T) -> T {
    match lang {
        Language::De => de,
        Language::En => en,
    }
}
