//! Zustand der App (`WingetApp`) und alles, was nicht direkt gezeichnet wird:
//! Hintergrund-Ereignisse vom Agent, Autostart und Update-Prüfung.

use eframe::egui;
use std::net::IpAddr;
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::autostart::{
    autostart_task_exists, install_autostart, remove_autostart, run_autostart_task, AutostartEvent,
};
use crate::history::{self, HistoryEntry};
use crate::i18n::{pick, Language};
use crate::parse::{PackageItem, UpgradeItem};
use crate::trust::TrustStore;
use crate::ui::{PackagesTab, Page, RemoteTab};
use crate::winget::{is_noise_line, visible_part, winget};
use crate::{agent, protocol, remote_ui, updater};

/// Was die App gerade im Hintergrund tut. Ersetzt die früheren Einzel-Flags
/// (running, searching, installing, ...): Es kann immer nur EINE Sache laufen,
/// und das Zurücksetzen passiert an genau einer Stelle (`Busy::Idle`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Busy {
    Idle,
    ListUpgrades,
    InstallUpgrades,
    Search,
    InstallSearch,
    Installing,
    LoadInstalled,
    Uninstalling,
    Details,
}

impl Busy {
    pub(crate) fn is_active(self) -> bool {
        self != Busy::Idle
    }
}

/// Nachrichten, die vom Hintergrund-Thread (winget-Ausführung) ans UI
/// zurückgeschickt werden.
pub(crate) enum TerminalMsg {
    /// Ein Befehl wurde gestartet (für die Anzeige "$ winget ...").
    Started(String),
    /// Ausgabe (stdout/stderr) ist fertig - der Befehl ist damit beendet.
    Output { text: String, success: bool },
    /// Zwischenergebnis eines Befehls mit mehreren Schritten (z. B. ein
    /// Paket von mehreren Updates). Beendet den Befehl NICHT.
    Progress { text: String, summary: String },
    /// Hinweiszeile für die Konsole, ändert am laufenden Befehl nichts.
    Info(String),
    /// Ergebnis der Versionsabfrage (für die Statusleiste unten rechts).
    VersionResult(String),
    /// Ergebnis von "winget upgrade", bereits in einzelne Pakete geparst.
    UpgradeList(Vec<UpgradeItem>),
    /// Ergebnis von "winget search ...", geparst in einzelne Pakete.
    SearchResult(Vec<PackageItem>),
    /// Ergebnis der Online-Paketsuche aus dem Installieren-Fenster.
    InstallSearchResult(Vec<PackageItem>),
    /// Ergebnis von "winget list" für das Deinstallieren-Fenster.
    InstalledList(Vec<PackageItem>),
    /// Hintergrund-Zählung (Pakete + Updates) ist fertig.
    ScanDone,
    /// Ergebnis von "winget show ...".
    DetailsResult(String),
}

/// Zustand des Fernzugriffs auf DIESEN PC (Agent in der App).
pub(crate) enum AgentStatus {
    Off,
    Listening {
        ip: Option<IpAddr>,
        password: String,
        /// Läuft die App mit Administratorrechten?
        admin: bool,
        /// Fingerabdruck des TLS-Zertifikats dieses PCs (zum Vergleichen).
        fingerprint: String,
    },
    Failed(String),
}

/// Ein Haupt-PC steuert gerade diesen PC.
pub(crate) struct RemoteSession {
    pub(crate) controller: String,
    pub(crate) ip: IpAddr,
    /// Befehl, der gerade ferngesteuert ausgeführt wird.
    pub(crate) current: Option<String>,
    /// Hier wurde "Trennen" gedrückt; es läuft nur noch der aktuelle Schritt zu Ende.
    pub(crate) ending: bool,
}

/// Offene Anfrage eines noch unbekannten Haupt-PCs.
pub(crate) struct AccessRequest {
    pub(crate) id: u64,
    pub(crate) controller: String,
    pub(crate) ip: IpAddr,
    pub(crate) fingerprint: String,
    pub(crate) since: Instant,
}

/// Name und Version der App (Version kommt aus der Cargo.toml).
pub(crate) const APP_NAME: &str = "Abk-WingetApp";
pub(crate) const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Verbirgt einen Code für die Anzeige, behält aber die Gruppierung bei
/// ("3FA9-27BC" -> "••••-••••").
pub(crate) fn mask_code(code: &str) -> String {
    code.chars()
        .map(|c| if c == '-' || c == ' ' { c } else { '•' })
        .collect()
}

/// Versionsverlauf (Timeline): `CHANGELOG.md` wird beim Build eingebettet, neue
/// Releases von GitHub kommen beim Start dazu (siehe history.rs).
/// Pfad ist relativ zu dieser Datei (src/app.rs) - also src/CHANGELOG.md, wie bisher.
pub(crate) const CHANGELOG: &str = include_str!("CHANGELOG.md");

/// Eine Zeile der Aktivitätskonsole mit Uhrzeit.
pub(crate) struct ConsoleLine {
    pub(crate) time: String,
    pub(crate) text: String,
}

/// Inhalt der Aktivitätskonsole. Verhält sich beim Schreiben wie die frühere
/// `Vec<String>` (`push`, `clear`), merkt sich aber zu jeder Zeile die Uhrzeit.
#[derive(Default)]
pub(crate) struct ConsoleLog {
    lines: Vec<ConsoleLine>,
}

impl ConsoleLog {
    pub(crate) fn push(&mut self, text: impl Into<String>) {
        let text = text.into();
        // Leerzeilen (Abstand zwischen Befehlen) ohne Uhrzeit.
        let time = if text.trim().is_empty() {
            String::new()
        } else {
            crate::clock::now_hms()
        };
        self.lines.push(ConsoleLine { time, text });
    }

    pub(crate) fn clear(&mut self) {
        self.lines.clear();
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &ConsoleLine> {
        self.lines.iter()
    }

    pub(crate) fn last(&self) -> Option<&ConsoleLine> {
        self.lines.iter().rev().find(|l| !l.text.trim().is_empty())
    }
}

/// Ein abgeschlossener Vorgang für "Letzte Aktivitäten".
pub(crate) struct Activity {
    pub(crate) title: String,
    pub(crate) success: bool,
    pub(crate) at: std::time::Instant,
}

pub(crate) struct WingetApp {
    pub(crate) dark_mode: bool,
    pub(crate) fullscreen: bool,

    // --- Navigation (0.7: Seiten statt Fenster) ---
    pub(crate) page: Page,
    pub(crate) packages_tab: PackagesTab,
    pub(crate) remote_tab: RemoteTab,
    /// Ausgabe-Bereich (Terminal) unten aufgeklappt?
    pub(crate) console_open: bool,
    /// Schnellsuche oben in der Kopfzeile.
    pub(crate) header_search: String,

    // --- Dynamisches Design (Einstellungen) ---
    pub(crate) accent_color: egui::Color32,
    pub(crate) font_size: f32,
    pub(crate) language: Language,

    // --- Terminal-Bereich ---
    pub(crate) busy: Busy,
    pub(crate) terminal_lines: ConsoleLog,
    /// Abgeschlossene Vorgänge, neueste zuerst (für das Dashboard).
    pub(crate) activities: Vec<Activity>,
    /// Vorgang, der gerade läuft (Titel aus der "$ ..."-Zeile).
    pub(crate) current_activity: Option<String>,
    pub(crate) tx: Sender<TerminalMsg>,
    pub(crate) rx: Receiver<TerminalMsg>,

    // --- Statusleiste ---
    pub(crate) winget_version: Option<String>,

    // --- Update-Auswahl ---
    pub(crate) upgrade_items: Vec<UpgradeItem>,
    pub(crate) upgrades_loaded: bool,
    pub(crate) pending_select_all: bool,

    // --- Verlauf / Timeline ---
    pub(crate) remote: remote_ui::RemotePanel,
    pub(crate) selected_timeline_index: Option<usize>,

    // --- Paket suchen ---
    pub(crate) search_query: String,
    pub(crate) search_results: Vec<PackageItem>,
    pub(crate) search_all_results: Vec<PackageItem>,
    pub(crate) search_page: usize,
    pub(crate) search_has_more: bool,

    // --- Paket installieren ---
    pub(crate) install_query: String,
    pub(crate) install_results: Vec<PackageItem>,
    pub(crate) install_all_results: Vec<PackageItem>,
    pub(crate) install_shown: usize,
    pub(crate) install_has_more: bool,

    // --- Paket deinstallieren ---
    pub(crate) uninstall_query: String,
    pub(crate) installed_packages: Vec<PackageItem>,
    /// Wurde `winget list` schon einmal geladen? (Zahl auf dem Dashboard)
    pub(crate) installed_loaded: bool,
    /// Läuft gerade die Hintergrund-Zählung von Paketen und Updates?
    pub(crate) scanning: bool,
    /// Hintergrund mit bewegtem Wasser und aufsteigenden Blasen.
    pub(crate) animate_background: bool,
    /// Hintergrund: ruhiger Standard oder "Frutiger Aero" (Wasser).
    pub(crate) background: crate::theme::Background,
    /// App-Icon (für die Seitenleiste).
    pub(crate) app_icon: Option<egui::TextureHandle>,

    // --- Paket-Details ---
    pub(crate) details_query: String,
    pub(crate) details_text: String,

    // --- Terminal leeren: Bestätigung ---
    pub(crate) show_confirm_clear: bool,

    // --- Fernzugriff auf DIESEN PC (Agent läuft in der App mit) ---
    pub(crate) egui_ctx: Option<egui::Context>,
    pub(crate) agent: Option<agent::AgentHandle>,
    pub(crate) agent_tx: Sender<agent::AgentEvent>,
    pub(crate) agent_rx: Receiver<agent::AgentEvent>,
    pub(crate) agent_status: AgentStatus,
    /// Verbindungscode im Klartext anzeigen? Standard: verborgen (Schutz vor
    /// neugierigen Blicken / Bildschirmfreigabe).
    pub(crate) show_code: bool,
    pub(crate) allow_remote: bool,
    /// Zuletzt gespeicherter Stand (`None` = noch nicht geladen, dann nie speichern).
    pub(crate) saved_settings: Option<crate::settings::Settings>,
    /// `Some` = ein Haupt-PC steuert diesen PC -> Hinweis mit "Trennen" oben.
    pub(crate) remote_session: Option<RemoteSession>,
    /// Ein Haupt-PC wartet auf "Erlauben" oder "Ablehnen".
    pub(crate) access_request: Option<AccessRequest>,
    /// Haupt-PCs mit "Immer erlauben" (gemeinsam mit dem Agent).
    pub(crate) trusted: Arc<crate::trust::TrustStore>,
    /// Chat mit dem Haupt-PC, der diesen PC steuert.
    pub(crate) chat: crate::chat::Chat,

    // --- Autostart mit Administratorrechten ---
    /// Ist die geplante Aufgabe eingerichtet? `None` = noch nicht geprüft.
    pub(crate) autostart: Option<bool>,
    /// Einrichten/Entfernen läuft gerade (wartet ggf. auf die UAC-Abfrage).
    pub(crate) autostart_busy: bool,
    pub(crate) autostart_tx: Sender<AutostartEvent>,
    pub(crate) autostart_rx: Receiver<AutostartEvent>,

    // --- Update-Hinweis (neue Version auf GitHub) ---
    /// `Some` = es gibt eine neuere Version (Hinweis in Kopfzeile und Übersicht).
    pub(crate) update_info: Option<updater::UpdateInfo>,
    /// Hinweis-Karte auf der Übersicht sichtbar ("Später" blendet sie aus).
    pub(crate) show_update: bool,
    pub(crate) update_rx: Receiver<updater::UpdateInfo>,
    pub(crate) update_tx: Sender<updater::UpdateInfo>,

    // --- Versionsverlauf (Timeline): eingebettetes Changelog + Releases von GitHub ---
    pub(crate) history: Vec<HistoryEntry>,
    pub(crate) history_rx: Receiver<Vec<updater::ReleaseEntry>>,
    pub(crate) history_tx: Sender<Vec<updater::ReleaseEntry>>,
}

impl Default for WingetApp {
    fn default() -> Self {
        let (tx, rx) = std::sync::mpsc::channel();
        let (agent_tx, agent_rx) = std::sync::mpsc::channel();
        let (autostart_tx, autostart_rx) = std::sync::mpsc::channel();
        let (update_tx, update_rx) = std::sync::mpsc::channel();
        let (history_tx, history_rx) = std::sync::mpsc::channel();

        {
            let version_tx = tx.clone();
            std::thread::spawn(move || {
                let result = winget().arg("--version").output();
                let text = match result {
                    Ok(output) => {
                        let mut s = String::from_utf8_lossy(&output.stdout).trim().to_string();
                        if s.is_empty() {
                            s = String::from_utf8_lossy(&output.stderr).trim().to_string();
                        }
                        if s.is_empty() {
                            "unbekannt".to_string()
                        } else {
                            s
                        }
                    }
                    Err(_) => "nicht gefunden".to_string(),
                };
                let _ = version_tx.send(TerminalMsg::VersionResult(text));
            });
        }

        let mut app = Self {
            dark_mode: false,
            fullscreen: false,
            page: Page::Overview,
            packages_tab: PackagesTab::Search,
            remote_tab: RemoteTab::Control,
            console_open: true,
            header_search: String::new(),

            accent_color: crate::theme::DEFAULT_ACCENT,
            font_size: 18.0,
            language: Language::De,

            busy: Busy::Idle,
            terminal_lines: {
                let mut log = ConsoleLog::default();
                log.push("Herzlich willkommen bei der Abk-WingetApp!");
                log.push("Links findest du alle Bereiche. Bei Fragen hilft \"Hilfe\" unten in der Seitenleiste.");
                log.push("");
                log
            },
            activities: Vec::new(),
            current_activity: None,
            tx,
            rx,
            winget_version: None,

            upgrade_items: Vec::new(),
            upgrades_loaded: false,
            pending_select_all: false,

            remote: remote_ui::RemotePanel::default(),
            selected_timeline_index: None,

            search_query: String::new(),
            search_results: Vec::new(),
            search_all_results: Vec::new(),
            search_page: 0,
            search_has_more: false,

            install_query: String::new(),
            install_results: Vec::new(),
            install_all_results: Vec::new(),
            install_shown: 0,
            install_has_more: false,

            uninstall_query: String::new(),
            installed_packages: Vec::new(),
            installed_loaded: false,
            scanning: false,
            animate_background: true,
            background: crate::theme::Background::Clean,
            app_icon: None,

            details_query: String::new(),
            details_text: String::new(),

            show_confirm_clear: false,

            egui_ctx: None,
            agent: None,
            agent_tx,
            agent_rx,
            agent_status: AgentStatus::Off,
            show_code: false,
            allow_remote: true,
            saved_settings: None,
            remote_session: None,
            access_request: None,
            trusted: Arc::default(),
            chat: Default::default(),

            autostart: None,
            autostart_busy: false,
            autostart_tx,
            autostart_rx,

            update_info: None,
            show_update: false,
            update_rx,
            update_tx,
            history: history::parse_changelog(CHANGELOG),
            history_rx,
            history_tx,
        };
        app.set_theme(false);
        app
    }
}

impl WingetApp {
    pub(crate) fn new(cc: &eframe::CreationContext<'_>) -> Self {
        crate::theme::install_fonts(&cc.egui_ctx);
        let mut app = Self::default();
        app.egui_ctx = Some(cc.egui_ctx.clone());
        app.app_icon = load_app_icon(&cc.egui_ctx);
        app.load_settings();
        app.trusted = Arc::new(TrustStore::load(TrustStore::default_path().as_deref()));
        if app.allow_remote {
            app.start_agent();
        }
        // Pakete und Updates gleich beim Start im Hintergrund zählen.
        app.start_background_scan();
        // Im Hintergrund nachsehen, ob der Autostart schon eingerichtet ist.
        let tx = app.autostart_tx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(AutostartEvent::Status(autostart_task_exists()));
        });
        // Einmal pro Tag im Hintergrund nach einer neuen Version suchen.
        let tx = app.update_tx.clone();
        let htx = app.history_tx.clone();
        let ctx = cc.egui_ctx.clone();
        std::thread::spawn(move || {
            let releases = updater::load_releases();
            if releases.is_empty() {
                return;
            }
            if let Some(info) = updater::newest_if_newer(&releases, APP_VERSION) {
                let _ = tx.send(info);
            }
            // Alle veröffentlichten Releases landen zusätzlich im Zeitstrahl.
            let _ = htx.send(releases);
            ctx.request_repaint();
        });
        app
    }

    pub(crate) fn poll_update(&mut self) {
        while let Ok(releases) = self.history_rx.try_recv() {
            self.history = history::merge(history::parse_changelog(CHANGELOG), &releases);
            self.selected_timeline_index = None; // Indizes haben sich verschoben
        }
        while let Ok(info) = self.update_rx.try_recv() {
            self.update_info = Some(info);
            self.show_update = true;
        }
    }

    /// Startet den Agent im Hintergrund: Ab jetzt kann ein anderer PC diesen
    /// PC mit dem Passwort fernsteuern - ohne Konsole und ohne `--agent`.
    pub(crate) fn start_agent(&mut self) {
        if self.agent.is_some() {
            return;
        }
        let tx = Mutex::new(self.agent_tx.clone());
        let ctx = self.egui_ctx.clone();
        let notify: agent::Notify = Arc::new(move |event| {
            // Nicht erst in `poll_agent_events`: Das läuft minimiert nicht.
            let alert: Option<fn()> = match &event {
                agent::AgentEvent::Request { .. } => Some(crate::attention::show_window),
                agent::AgentEvent::Chat { .. } => Some(crate::attention::flash_window),
                _ => None,
            };
            let _ = tx.lock().unwrap().send(event);
            if let Some(ctx) = &ctx {
                ctx.request_repaint();
            }
            if let Some(alert) = alert {
                alert();
            }
        });
        match agent::start_background(agent::DEFAULT_AGENT_BIND_ADDR, notify, Arc::clone(&self.trusted)) {
            Ok(handle) => self.agent = Some(handle),
            Err(e) => {
                let text = if e.kind() == std::io::ErrorKind::AddrInUse {
                    pick(
                        self.language,
                        format!(
                            "Port {} ist schon belegt - läuft die Abk-WingetApp (oder --agent) bereits?",
                            protocol::DEFAULT_AGENT_PORT
                        ),
                        format!(
                            "Port {} is already in use - is Abk-WingetApp (or --agent) already running?",
                            protocol::DEFAULT_AGENT_PORT
                        ),
                    )
                } else {
                    pick(
                        self.language,
                        format!("Fernzugriff konnte nicht gestartet werden: {e}"),
                        format!("Remote access could not be started: {e}"),
                    )
                };
                self.terminal_lines.push(format!("⚠ {text}"));
                self.agent_status = AgentStatus::Failed(text);
            }
        }
    }

    /// Trennt den Haupt-PC, der diesen PC gerade steuert.
    pub(crate) fn end_remote_session(&mut self) {
        if let Some(session) = &mut self.remote_session {
            session.ending = true;
        }
        if let Some(agent) = &self.agent {
            agent.disconnect_session();
        }
    }

    pub(crate) fn set_remote_allowed(&mut self, allowed: bool) {
        self.allow_remote = allowed;
        if allowed {
            self.start_agent();
        } else {
            // Fallenlassen beendet den Agent.
            self.agent = None;
            self.agent_status = AgentStatus::Off;
            self.note(
                "📡 Fernzugriff auf diesen PC ausgeschaltet.",
                "📡 Remote access to this PC switched off.",
            );
        }
    }

    pub(crate) fn poll_agent_events(&mut self, ctx: &egui::Context) {
        let lang = self.language;
        while let Ok(event) = self.agent_rx.try_recv() {
            match event {
                agent::AgentEvent::Listening {
                    lan_ip,
                    password,
                    admin,
                    fingerprint,
                    ..
                } => {
                    if !admin {
                        self.terminal_lines.push(pick(
                            lang,
                            "⚠ Die App läuft ohne Administratorrechte. Ferngesteuerte Updates wie \
                             Visual C++ oder .NET brauchen dann hier am PC eine Bestätigung per \
                             Mausklick. Abhilfe (einmalig): Einstellungen -> \"Mit Adminrechten \
                             automatisch starten\"."
                                .to_string(),
                            "⚠ The app is running without administrator rights. Remote updates such \
                             as Visual C++ or .NET will then need a click on this PC. Fix (once): \
                             Settings -> \"Start automatically with admin rights\"."
                                .to_string(),
                        ));
                    }
                    self.agent_status = AgentStatus::Listening {
                        ip: lan_ip,
                        password,
                        admin,
                        fingerprint,
                    };
                }
                agent::AgentEvent::Request {
                    id,
                    peer,
                    controller,
                    fingerprint,
                } => {
                    self.terminal_lines.push(pick(
                        lang,
                        format!("📡 {controller} ({}) möchte diesen PC steuern. Bitte erlauben oder ablehnen.", peer.ip()),
                        format!("📡 {controller} ({}) wants to control this PC. Please allow or deny.", peer.ip()),
                    ));
                    self.access_request = Some(AccessRequest {
                        id,
                        controller,
                        ip: peer.ip(),
                        fingerprint,
                        since: Instant::now(),
                    });
                }
                agent::AgentEvent::RequestClosed { id, peer, refused } => {
                    if self.access_request.as_ref().is_some_and(|r| r.id == id) {
                        self.access_request = None;
                    }
                    if let Some(reason) = refused {
                        self.terminal_lines.push(pick(
                            lang,
                            format!("📡 Keine Verbindung mit {}: {reason}", peer.ip()),
                            format!("📡 No connection with {}: {reason}", peer.ip()),
                        ));
                    }
                }
                agent::AgentEvent::Chat { text } => {
                    self.chat.received(text);
                    self.chat.open = true;
                }
                agent::AgentEvent::Connected {
                    peer,
                    controller,
                    fingerprint,
                } => {
                    self.chat.start(&fingerprint);
                    self.chat.open = false;
                    self.terminal_lines.push(pick(
                        lang,
                        format!(
                            "📡 {controller} ({}) hat sich verbunden und steuert jetzt diesen PC. \
                             Trennen geht jederzeit oben im Hinweis.",
                            peer.ip()
                        ),
                        format!(
                            "📡 {controller} ({}) connected and is now controlling this PC. \
                             You can disconnect at any time in the note at the top.",
                            peer.ip()
                        ),
                    ));
                    self.remote_session = Some(RemoteSession {
                        controller,
                        ip: peer.ip(),
                        current: None,
                        ending: false,
                    });
                    ctx.send_viewport_cmd(egui::ViewportCommand::RequestUserAttention(
                        egui::UserAttentionType::Informational,
                    ));
                }
                agent::AgentEvent::Disconnected { reason, .. } => {
                    if let Some(session) = self.remote_session.take() {
                        let reason = reason.trim_end_matches('.').to_string() + ".";
                        self.terminal_lines.push(pick(
                            lang,
                            format!(
                                "📡 Verbindung zu {} beendet: {reason}",
                                session.controller
                            ),
                            format!(
                                "📡 Connection to {} closed: {reason}",
                                session.controller
                            ),
                        ));
                        self.terminal_lines.push(String::new());
                    }
                }
                agent::AgentEvent::AuthFailed { peer } => {
                    self.terminal_lines.push(pick(
                        lang,
                        format!(
                            "⚠ Verbindungsversuch von {} mit falschem Passwort abgelehnt.",
                            peer.ip()
                        ),
                        format!("⚠ Connection attempt from {} rejected: wrong password.", peer.ip()),
                    ));
                }
                agent::AgentEvent::Refused { peer, reason } => {
                    self.terminal_lines.push(pick(
                        lang,
                        format!("⚠ Verbindung von {} abgelehnt: {reason}", peer.ip()),
                        format!("⚠ Connection from {} refused: {reason}", peer.ip()),
                    ));
                }
                agent::AgentEvent::JobStarted { description } => {
                    self.terminal_lines.push(pick(
                        lang,
                        format!("↳ Ferngesteuert: {description}"),
                        format!("↳ Remote-controlled: {description}"),
                    ));
                    if let Some(session) = &mut self.remote_session {
                        session.current = Some(description);
                    }
                }
                agent::AgentEvent::JobFinished { success, changed } => {
                    if changed {
                        // Der Haupt-PC hat hier etwas geändert: Listen neu laden.
                        self.start_background_scan();
                    }
                    if let Some(session) = &mut self.remote_session {
                        session.current = None;
                    }
                    if !success {
                        self.note(
                            "↳ Ferngesteuerter Befehl mit Fehler beendet.",
                            "↳ Remote-controlled command finished with an error.",
                        );
                    }
                }
                agent::AgentEvent::Stopped => {
                    if !self.allow_remote {
                        self.agent_status = AgentStatus::Off;
                    }
                }
            }
        }
    }

    /// Schreibt winget-Ausgabe ins Terminal, ohne Spinner und Fortschrittsbalken.
    pub(crate) fn push_output_lines(&mut self, text: &str) {
        for line in text.lines() {
            let line = visible_part(line).trim_end();
            if !line.is_empty() && !is_noise_line(line) {
                self.terminal_lines.push(line.to_string());
            }
        }
    }

    pub(crate) fn t(&self, de: &'static str, en: &'static str) -> &'static str {
        pick(self.language, de, en)
    }

    /// Hängt eine (übersetzte) Zeile ans Terminal an.
    /// Richtet den Autostart mit Administratorrechten ein (im Hintergrund, weil
    /// auf die UAC-Abfrage gewartet wird).
    pub(crate) fn setup_autostart(&mut self) {
        if self.autostart_busy {
            return;
        }
        self.autostart_busy = true;
        self.note(
            "🛡 Richte \"Mit Adminrechten automatisch starten\" ein - bitte die Windows-Abfrage einmal mit \"Ja\" bestätigen ...",
            "🛡 Setting up \"start automatically with admin rights\" - please confirm the Windows prompt once with \"Yes\" ...",
        );
        let tx = self.autostart_tx.clone();
        let ctx = self.egui_ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(AutostartEvent::Installed(install_autostart()));
            if let Some(ctx) = ctx {
                ctx.request_repaint();
            }
        });
    }

    pub(crate) fn teardown_autostart(&mut self) {
        if self.autostart_busy {
            return;
        }
        self.autostart_busy = true;
        let tx = self.autostart_tx.clone();
        let ctx = self.egui_ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(AutostartEvent::Removed(remove_autostart()));
            if let Some(ctx) = ctx {
                ctx.request_repaint();
            }
        });
    }

    pub(crate) fn poll_autostart(&mut self, ctx: &egui::Context) {
        let lang = self.language;
        while let Ok(event) = self.autostart_rx.try_recv() {
            match event {
                AutostartEvent::Status(exists) => self.autostart = Some(exists),
                AutostartEvent::Installed(Ok(())) => {
                    self.autostart_busy = false;
                    self.autostart = Some(true);
                    if protocol::is_elevated() {
                        self.note(
                            "✔ Eingerichtet: Die App startet ab jetzt bei jeder Anmeldung mit Administratorrechten.",
                            "✔ Done: from now on the app starts with administrator rights at every sign-in.",
                        );
                        continue;
                    }
                    // Gleich mit Adminrechten neu starten - über die Aufgabe, also
                    // ohne weitere Abfrage. Vorher den Port freigeben.
                    self.note(
                        "✔ Eingerichtet. Die App startet jetzt mit Administratorrechten neu ...",
                        "✔ Done. The app now restarts with administrator rights ...",
                    );
                    self.agent = None;
                    match run_autostart_task() {
                        Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                        Err(e) => {
                            self.terminal_lines.push(pick(
                                lang,
                                format!(
                                    "⚠ Neustart fehlgeschlagen ({e}). Bitte die App einmal schließen und neu öffnen."
                                ),
                                format!("⚠ Restart failed ({e}). Please close and reopen the app once."),
                            ));
                            if self.allow_remote {
                                self.start_agent();
                            }
                        }
                    }
                }
                AutostartEvent::Installed(Err(e)) => {
                    self.autostart_busy = false;
                    self.terminal_lines.push(pick(
                        lang,
                        format!("✖ Autostart mit Adminrechten nicht eingerichtet: {e}"),
                        format!("✖ Start with admin rights was not set up: {e}"),
                    ));
                }
                AutostartEvent::Removed(result) => {
                    self.autostart_busy = false;
                    match result {
                        Ok(()) => {
                            self.autostart = Some(false);
                            self.note(
                                "✔ Autostart mit Adminrechten entfernt.",
                                "✔ Start with admin rights removed.",
                            );
                        }
                        Err(e) => self.terminal_lines.push(pick(
                            lang,
                            format!("✖ Autostart konnte nicht entfernt werden: {e}"),
                            format!("✖ Could not remove the autostart: {e}"),
                        )),
                    }
                }
            }
        }
        if self.autostart_busy {
            ctx.request_repaint_after(Duration::from_millis(300));
        }
    }

    pub(crate) fn note(&mut self, de: &'static str, en: &'static str) {
        let line = self.t(de, en).to_string();
        self.terminal_lines.push(line);
    }

    pub(crate) fn warn_busy(&mut self) {
        self.note(
            "⚠ Es läuft bereits ein Befehl, bitte warten...",
            "⚠ A command is already running, please wait...",
        );
    }

    pub(crate) fn set_theme(&mut self, dark_mode: bool) {
        self.dark_mode = dark_mode;
    }

    /// Merkt sich einen abgeschlossenen Vorgang für "Letzte Aktivitäten".
    pub(crate) fn record_activity(&mut self, title: String, success: bool) {
        self.activities.insert(
            0,
            Activity {
                title,
                success,
                at: std::time::Instant::now(),
            },
        );
        self.activities.truncate(50);
    }
}

/// Das App-Icon (assets/icon.png) als PNG-Bytes - auch für das Fenster-Icon.
pub(crate) const APP_ICON_PNG: &[u8] = include_bytes!("../assets/icon.png");

/// Lädt das App-Icon als Textur für die Seitenleiste.
fn load_app_icon(ctx: &egui::Context) -> Option<egui::TextureHandle> {
    let icon = eframe::icon_data::from_png_bytes(APP_ICON_PNG).ok()?;
    let image = egui::ColorImage::from_rgba_unmultiplied([icon.width as usize, icon.height as usize], &icon.rgba);
    Some(ctx.load_texture("app_icon", image, egui::TextureOptions::LINEAR))
}
