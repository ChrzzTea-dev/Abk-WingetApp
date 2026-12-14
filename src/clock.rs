//! Uhrzeit für die Aktivitätskonsole und "vor X Min." für die Aktivitäten -
//! ohne zusätzliche Abhängigkeit.

use std::time::{Duration, Instant};

use crate::i18n::{pick, Language};

/// Aktuelle Uhrzeit als "HH:MM:SS" (unter Windows die lokale Zeit).
pub(crate) fn now_hms() -> String {
    #[cfg(windows)]
    {
        #[repr(C)]
        struct SystemTime {
            year: u16,
            month: u16,
            day_of_week: u16,
            day: u16,
            hour: u16,
            minute: u16,
            second: u16,
            milliseconds: u16,
        }
        #[link(name = "kernel32")]
        extern "system" {
            fn GetLocalTime(time: *mut SystemTime);
        }
        let mut t = SystemTime {
            year: 0,
            month: 0,
            day_of_week: 0,
            day: 0,
            hour: 0,
            minute: 0,
            second: 0,
            milliseconds: 0,
        };
        // SAFETY: GetLocalTime füllt nur die übergebene Struktur.
        unsafe { GetLocalTime(&mut t) };
        format!("{:02}:{:02}:{:02}", t.hour, t.minute, t.second)
    }
    #[cfg(not(windows))]
    {
        // Außerhalb von Windows (nur Entwicklung): UTC.
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        format!("{:02}:{:02}:{:02}", (secs / 3600) % 24, (secs / 60) % 60, secs % 60)
    }
}

/// "gerade eben", "vor 5 Min.", "vor 2 Std."
pub(crate) fn ago(at: Instant, lang: Language) -> String {
    let elapsed = at.elapsed();
    if elapsed < Duration::from_secs(60) {
        pick(lang, "gerade eben", "just now").to_string()
    } else if elapsed < Duration::from_secs(3600) {
        let m = elapsed.as_secs() / 60;
        pick(lang, format!("vor {m} Min."), format!("{m} min ago"))
    } else {
        let h = elapsed.as_secs() / 3600;
        pick(lang, format!("vor {h} Std."), format!("{h} h ago"))
    }
}
