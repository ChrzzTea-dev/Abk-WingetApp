// Im Release-Build kein zusätzliches schwarzes Konsolenfenster hinter der App.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

//! Abk-WingetApp - grafische Oberfläche für winget.
//!
//! Aufbau (seit 0.7):
//! - `app.rs`        Zustand der App und Hintergrund-Ereignisse (Agent, Autostart, Updates)
//! - `actions.rs`    alle winget-Aktionen (laufen in eigenen Threads)
//! - `winget.rs`     winget aufrufen, Ausgabe aufbereiten
//! - `parse.rs`      winget-Tabellen lesen (list / search / upgrade)
//! - `autostart.rs`  Start mit Adminrechten über die Aufgabenplanung
//! - `i18n.rs`       Deutsch / Englisch
//! - `clock.rs`      Uhrzeit für die Aktivitätskonsole
//! - `theme.rs`      Farben, Schrift, egui-Style
//! - `timeline.rs`   Versionsverlauf als Grafik
//! - `ui/`           Oberfläche: Seitenleiste, Kopfzeile, Ausgabe, Seiten
//! - agent / protocol / tls / remote_ui / history / updater: unverändert

use eframe::egui;

mod actions;
mod app;
mod attention;
mod autostart;
mod clock;
mod i18n;
mod parse;
mod theme;
mod timeline;
mod ui;
mod winget;

// Fernsteuerung: Protokoll, Agent (läuft in der App mit) und Remote-Fenster.
mod agent;
mod chat;
mod history;
mod protocol;
mod remote_ui;
mod settings;
mod tls;
mod trust;
mod updater;

// Alles, was früher direkt in main.rs stand, ist weiterhin unter `crate::...`
// erreichbar (z. B. `crate::APP_NAME`, `crate::winget()`,
// `crate::parse_upgrade_output`). So müssen agent.rs, remote_ui.rs usw.
// nicht angepasst werden.
#[allow(unused_imports)]
pub(crate) use app::*;
#[allow(unused_imports)]
pub(crate) use autostart::*;
#[allow(unused_imports)]
pub(crate) use i18n::*;
#[allow(unused_imports)]
pub(crate) use parse::*;
#[allow(unused_imports)]
pub(crate) use theme::{terminal_line_color, AMBER, GREEN, RED, TERM_BG};
#[allow(unused_imports)]
pub(crate) use ui::widgets::{select_all_checkbox, status_pill};
#[allow(unused_imports)]
pub(crate) use winget::*;

/// Öffnet für den `--agent`-Modus ein Konsolenfenster (die App selbst ist
/// unter Windows ein reines Fenster-Programm ohne Konsole).
#[cfg(windows)]
fn open_console() {
    #[link(name = "kernel32")]
    extern "system" {
        fn AllocConsole() -> i32;
    }
    // SAFETY: AllocConsole hat keine Vorbedingungen; schlägt es fehl (schon
    // eine Konsole vorhanden), passiert einfach nichts.
    unsafe {
        AllocConsole();
    }
}

#[cfg(not(windows))]
fn open_console() {}

fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    // Betrieb ohne Oberfläche (nur noch selten nötig: Der Agent läuft
    // automatisch mit, sobald die App geöffnet ist).
    if let Some(agent_index) = args.iter().position(|arg| arg == "--agent") {
        open_console();
        let addr = args.get(agent_index + 1).map(String::as_str);
        if let Err(error) = agent::run_agent_cli(addr) {
            eprintln!("Agent konnte nicht gestartet werden: {error}");
            eprintln!("(Enter zum Schließen)");
            let _ = std::io::stdin().read_line(&mut String::new());
            std::process::exit(1);
        }
        return Ok(());
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1360.0, 880.0])
            .with_min_inner_size([1080.0, 680.0])
            .with_title(format!("{APP_NAME} {APP_VERSION}"))
            .with_icon(std::sync::Arc::new(
                eframe::icon_data::from_png_bytes(app::APP_ICON_PNG).unwrap_or_default(),
            )),
        ..Default::default()
    };

    eframe::run_native(
        APP_NAME,
        options,
        Box::new(|cc| Ok(Box::new(WingetApp::new(cc)))),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_is_masked_but_keeps_groups() {
        assert_eq!(mask_code("3FA9-27BC-91D4-E0A1-5C7E"), "••••-••••-••••-••••-••••");
        assert_eq!(mask_code("eigenes Passwort"), "••••••• ••••••••");
    }

    /// So kommt die `winget upgrade`-Ausgabe zeilenweise vom Agent an
    /// (deutsche Spaltenköpfe, Fortschritts-Spinner bereits entfernt).
    #[test]
    fn remote_upgrade_output_is_parsed() {
        let raw = "Name                     ID                          Version      Verfügbar    Quelle\n\
----------------------------------------------------------------------------------------\n\
Google Chrome            Google.Chrome               124.0.6367.91  126.0.6478.63  winget\n\
7-Zip 23.01 (x64)        7zip.7zip                   23.01        24.07        winget\n\
3 Aktualisierungen verfügbar.";
        let items = parse_upgrade_output(raw);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].id, "Google.Chrome");
        assert_eq!(items[0].available_version, "126.0.6478.63");
        assert_eq!(items[1].name, "7-Zip 23.01 (x64)");
        assert_eq!(items[1].id, "7zip.7zip");
    }

    /// Lokale `winget`-Ausgabe enthält Spinner (`\r`) und Fortschrittsbalken -
    /// die dürfen weder als Paket erkannt werden noch die Kopfzeile verdecken.
    #[test]
    fn spinner_and_progress_bars_are_ignored() {
        let raw = "   - \r   \\ \rName      Id             Version  Verfügbar  Quelle\n\
------------------------------------------------------------\n\
  ██████████████▒▒▒▒▒▒  1.00 MB / 2.00 MB\n\
Git       Git.Git        2.44.0   2.45.1     winget\n";
        let items = parse_upgrade_output(raw);
        assert_eq!(items.len(), 1);
        assert_eq!(items[0].id, "Git.Git");
    }

    /// Kopfzeilen in anderen Sprachen dürfen nicht als Paket erkannt werden:
    /// Der Kopf wird an der Trennlinie darunter erkannt, nicht am Wort "Name".
    #[test]
    fn headers_in_other_languages_are_skipped() {
        let en = "Name   Id        Version  Available  Source\n\
-------------------------------------------------\n\
Git    Git.Git   2.44.0   2.45.1     winget\n\
1 upgrades available.";
        let fr = "Nom    ID        Version  Disponible  Source\n\
--------------------------------------------------\n\
Git    Git.Git   2.44.0   2.45.1      winget\n";
        for raw in [en, fr] {
            let items = parse_upgrade_output(raw);
            assert_eq!(items.len(), 1, "falsche Anzahl für:\n{raw}");
            assert_eq!(items[0].id, "Git.Git");
            assert_eq!(items[0].source, "winget");
        }
    }

    #[test]
    fn package_table_is_parsed_and_sorted() {
        let raw = "Name        Id           Version  Quelle\n\
------------------------------------------\n\
Zoom        Zoom.Zoom    5.0      winget\n\
7-Zip       7zip.7zip    23.01    winget\n";
        let items = parse_package_table(raw);
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].name, "7-Zip");
        assert_eq!(items[1].id, "Zoom.Zoom");
    }

    /// Echte winget-Ausgabe: Füllt ein Wert seine Spalte ganz aus, steht bis
    /// zur nächsten Spalte nur EIN Leerzeichen. Genau das hat in 0.5.1 Name+Id
    /// bzw. Id+Version zusammengeklebt (VC++ Redistributable, .NET Runtime).
    #[test]
    fn single_space_columns_are_split_by_position() {
        let raw = "Name                                                         ID                                 Version       Verfügbar     Quelle\n\
---------------------------------------------------------------------------------------------------------------------------------------\n\
Microsoft Visual C++ v14 Redistributable (x64) - 14.50.35719 Microsoft.VCRedist.2015+.x64       14.44.35211.0 14.50.35719.0 winget\n\
Microsoft Visual C++ v14 Redistributable (x86) - 14.50.35719 Microsoft.VCRedist.2015+.x86       14.44.35211.0 14.50.35719.0 winget\n\
Microsoft Windows Desktop Runtime - 10.0.5 (x64)             Microsoft.DotNet.DesktopRuntime.10 10.0.5        10.0.6        winget\n\
3 Aktualisierungen verfügbar.\n";
        let items = parse_upgrade_output(raw);
        assert_eq!(items.len(), 3, "Fußzeile darf kein Paket sein");
        assert_eq!(items[0].name, "Microsoft Visual C++ v14 Redistributable (x64) - 14.50.35719");
        assert_eq!(items[0].id, "Microsoft.VCRedist.2015+.x64");
        assert_eq!(items[0].installed_version, "14.44.35211.0");
        assert_eq!(items[0].available_version, "14.50.35719.0");
        assert_eq!(items[1].id, "Microsoft.VCRedist.2015+.x86");
        assert_eq!(items[2].id, "Microsoft.DotNet.DesktopRuntime.10");
        assert_eq!(items[2].installed_version, "10.0.5");
        assert_eq!(items[2].available_version, "10.0.6");
        assert_eq!(items[2].source, "winget");
        for item in &items {
            assert!(crate::protocol::is_valid_package_id(&item.id), "ungültig: {}", item.id);
        }
    }

    #[test]
    fn search_with_empty_match_column_keeps_source() {
        let raw = "Name                    ID                                Version   Übereinstimmung  Quelle\n------------------------------------------------------------------------------------------\nMozilla Firefox         Mozilla.Firefox                   131.0                      winget\nFirefox Developer Ed.   Mozilla.Firefox.DeveloperEdition  132.0b9   Tag: firefox     winget";
        let items = parse_package_table(raw);
        assert_eq!(items.len(), 2);
        let dev = items.iter().find(|i| i.id == "Mozilla.Firefox.DeveloperEdition").unwrap();
        assert_eq!(dev.version, "132.0b9");
        assert_eq!(dev.source, "winget");
        let ff = items.iter().find(|i| i.id == "Mozilla.Firefox").unwrap();
        assert_eq!(ff.source, "winget");
    }

    #[test]
    fn list_with_arp_ids_and_wide_characters() {
        let raw = "Name            ID                                      Version   Verfügbar Quelle\n------------------------------------------------------------------------------------\nGit             Git.Git                                 2.44.0    2.45.1    winget\nIntel Treiber   ARP\\Machine\\X64\\Intel Driver Pack 1     1.2.3\n微信            Tencent.WeChat                          3.9.10              winget\nVisual Studio…  Microsoft.VisualStudio.2022.Community   17.9.0              winget";
        let items = parse_package_table(raw);
        assert_eq!(items.len(), 4, "{:?}", items.iter().map(|i| &i.id).collect::<Vec<_>>());
        let arp = items.iter().find(|i| i.name == "Intel Treiber").unwrap();
        assert_eq!(arp.id, "ARP\\Machine\\X64\\Intel Driver Pack 1");
        assert_eq!(arp.version, "1.2.3");
        let wechat = items.iter().find(|i| i.id == "Tencent.WeChat").unwrap();
        assert_eq!(wechat.name, "微信");
        assert_eq!(wechat.version, "3.9.10");
        assert!(items.iter().any(|i| i.id == "Microsoft.VisualStudio.2022.Community"));
    }

    #[test]
    fn second_table_with_own_header_is_read() {
        let raw = "Name        ID          Version  Verfügbar Quelle\n--------------------------------------------------\nGit         Git.Git     2.44.0   2.45.1    winget\n1 Aktualisierungen verfügbar.\nDie folgenden Pakete haben ein Upgrade verfügbar, erfordern jedoch ein explizites Targeting für das Upgrade:\nName            ID                  Version  Verfügbar Quelle\n--------------------------------------------------------------\nDiscord         Discord.Discord     1.0.9163 1.0.9170  winget";
        let items = parse_upgrade_output(raw);
        let ids: Vec<_> = items.iter().map(|i| i.id.as_str()).collect();
        assert_eq!(ids, ["Git.Git", "Discord.Discord"]);
        assert_eq!(items[1].available_version, "1.0.9170");
    }

    /// Schreibt die erzeugten PowerShell-Skripte in einen Ordner, damit sie
    /// mit PowerShell auf Syntaxfehler geprüft werden können.
    #[test]
    fn dump_powershell_scripts() {
        let Ok(dir) = std::env::var("ABK_DUMP_SCRIPTS") else { return };
        let install = autostart_install_script("C:\\Program Files\\Abk's App\\winget-app.exe", "BUERO\\Max");
        std::fs::write(format!("{dir}/install.ps1"), &install).unwrap();
        std::fs::write(format!("{dir}/remove.ps1"), autostart_remove_script()).unwrap();
        std::fs::write(format!("{dir}/elevate.ps1"), elevate_script(&ps_encode(&install))).unwrap();
    }

    /// Werte unabhängig mit Python berechnet (base64 von UTF-16LE).
    #[test]
    fn powershell_encoding_matches_reference() {
        assert_eq!(base64(b"Man"), "TWFu");
        assert_eq!(base64(b"Ma"), "TWE=");
        assert_eq!(base64(b"M"), "TQ==");
        assert_eq!(base64(b""), "");
        assert_eq!(ps_encode("exit 0"), "ZQB4AGkAdAAgADAA");
        // Pfad mit Leerzeichen, Apostroph und Umlaut übersteht das Quoting.
        let script = format!("$p = {}; ä", ps_quote("C:\\Program Files\\Abk's"));
        assert_eq!(
            ps_encode(&script),
            "JABwACAAPQAgACcAQwA6AFwAUAByAG8AZwByAGEAbQAgAEYAaQBsAGUAcwBcAEEAYgBrACcAJwBzACcAOwAgAOQA"
        );
    }

    #[test]
    fn select_all_toggles_between_all_and_none() {
        let item = |selected| UpgradeItem {
            selected,
            ..Default::default()
        };
        // Teilweise angehakt -> ein Klick hakt alle an.
        let mut items = vec![item(true), item(false), item(false)];
        toggle_all(&mut items);
        assert!(items.iter().all(|i| i.selected));
        // Alle angehakt -> ein Klick hakt alle ab ("vice versa").
        toggle_all(&mut items);
        assert!(items.iter().all(|i| !i.selected));
        // Keins angehakt -> alle an.
        toggle_all(&mut items);
        assert!(items.iter().all(|i| i.selected));
        // Leere Liste: nichts passiert, kein Absturz.
        toggle_all(&mut []);
    }

    #[test]
    fn only_real_winget_ids_are_accepted() {
        assert!(is_package_id("Git.Git"));
        assert!(is_package_id("Microsoft.VisualStudioCode"));
        assert!(!is_package_id("7-Zip 23.01 (x64)"));
        assert!(!is_package_id("Firefox"));
        assert!(!is_package_id("ARP\\Machine\\X64\\Foo.Bar"));
        assert!(!is_package_id("MSIX\\Some.App_1.0"));
        assert!(!is_package_id(""));
    }
}
