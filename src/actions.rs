//! Alle winget-Aktionen der App. Jede läuft in einem eigenen Thread und
//! meldet sich per `TerminalMsg` zurück.

use eframe::egui;

use crate::app::{Busy, TerminalMsg, WingetApp};
use crate::i18n::pick;
use crate::parse::{parse_package_table, parse_upgrade_output, UpgradeItem, INSTALL_PAGE_SIZE, SEARCH_PAGE_SIZE};
use crate::protocol;
use crate::ui::Page;
use crate::winget::{change_lock, combine_output, winget};

impl WingetApp {
    pub(crate) fn run_list_upgrades(&mut self) {
        if self.busy.is_active() {
            self.warn_busy();
            return;
        }

        self.busy = Busy::ListUpgrades;
        let tx = self.tx.clone();
        let _ = tx.send(TerminalMsg::Started("$ winget upgrade".to_string()));

        let lang = self.language;
        std::thread::spawn(move || {
            let result = winget().args(["upgrade", "--accept-source-agreements"]).output();

            match result {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
                    let items = parse_upgrade_output(&stdout);

                    let mut text = combine_output(&output);
                    if text.trim().is_empty() {
                        text = pick(lang, "(keine Ausgabe)", "(no output)").to_string();
                    }

                    let _ = tx.send(TerminalMsg::Output {
                        text,
                        success: output.status.success(),
                    });
                    let _ = tx.send(TerminalMsg::UpgradeList(items));
                }
                Err(e) => {
                    let _ = tx.send(TerminalMsg::Output {
                        text: pick(
                            lang,
                            format!("Fehler beim Ausführen von winget: {e}"),
                            format!("Error running winget: {e}"),
                        ),
                        success: false,
                    });
                    let _ = tx.send(TerminalMsg::UpgradeList(Vec::new()));
                }
            }
        });
    }

    pub(crate) fn install_selected_upgrades(&mut self) {
        if self.busy.is_active() {
            self.warn_busy();
            return;
        }

        let selected: Vec<(String, String)> = self
            .upgrade_items
            .iter()
            .filter(|item| item.selected)
            .map(|item| (item.id.clone(), item.name.clone()))
            .collect();

        if selected.is_empty() {
            self.note(
                "⚠ Es wurde kein Programm zum Aktualisieren ausgewählt.",
                "⚠ No program was selected for updating.",
            );
            return;
        }

        self.busy = Busy::InstallUpgrades;
        let tx = self.tx.clone();

        let lang = self.language;
        std::thread::spawn(move || {
            let mut done: Vec<String> = Vec::new();
            let mut failed: Vec<String> = Vec::new();
            for (id, name) in selected {
                let display = format!("$ winget upgrade --id {id} -e");
                let _ = tx.send(TerminalMsg::Started(display));

                let _lock = change_lock(|| {
                    let _ = tx.send(TerminalMsg::Info(wait_text(lang)));
                });
                let result = winget()
                    .args([
                        "upgrade",
                        "--id",
                        &id,
                        "-e",
                        "--silent",
                        "--accept-package-agreements",
                        "--accept-source-agreements",
                        "--disable-interactivity",
                    ])
                    .output();

                // Zwischenergebnis: beendet den Gesamt-Befehl noch NICHT
                // (vorher wurde "running" schon nach dem ersten Paket
                // zurückgesetzt, obwohl noch Updates liefen).
                let msg = match result {
                    Ok(output) => {
                        let text = combine_output(&output);
                        let code = output.status.code();
                        let why = protocol::describe_exit_code(code);
                        let summary = match protocol::classify_exit(output.status.success(), code) {
                            protocol::Outcome::Ok => {
                                done.push(name.clone());
                                pick(lang, format!("✔ {name} aktualisiert"), format!("✔ {name} updated"))
                            }
                            protocol::Outcome::OkNeedsRestart => {
                                done.push(name.clone());
                                pick(
                                    lang,
                                    format!("✔ {name} aktualisiert - {why}"),
                                    format!("✔ {name} updated - restart required ({why})"),
                                )
                            }
                            protocol::Outcome::Failed => {
                                failed.push(format!("{name} ({why})"));
                                pick(
                                    lang,
                                    format!("✖ {name} wurde nicht aktualisiert - {why}"),
                                    format!("✖ {name} was not updated - {why}"),
                                )
                            }
                        };
                        TerminalMsg::Progress { text, summary }
                    }
                    Err(e) => {
                        failed.push(name.clone());
                        TerminalMsg::Progress {
                            text: String::new(),
                            summary: pick(
                                lang,
                                format!("✖ Fehler beim Aktualisieren von {name}: {e}"),
                                format!("✖ Error updating {name}: {e}"),
                            ),
                        }
                    }
                };
                let _ = tx.send(msg);
            }
            let text = if failed.is_empty() {
                pick(
                    lang,
                    format!("━━ Fertig: {} Update(s) installiert: {}", done.len(), done.join(", ")),
                    format!("━━ Done: {} update(s) installed: {}", done.len(), done.join(", ")),
                )
            } else {
                pick(
                    lang,
                    format!(
                        "━━ Fertig: {} von {} Update(s) installiert. Nicht aktualisiert: {}",
                        done.len(),
                        done.len() + failed.len(),
                        failed.join("; ")
                    ),
                    format!(
                        "━━ Done: {} of {} update(s) installed. Not updated: {}",
                        done.len(),
                        done.len() + failed.len(),
                        failed.join("; ")
                    ),
                )
            };
            let _ = tx.send(TerminalMsg::Output {
                text,
                success: failed.is_empty(),
            });
        });
    }

    pub(crate) fn load_demo_upgrades(&mut self) {
        if self.busy.is_active() {
            self.warn_busy();
            return;
        }

        let demo_items = vec![
            UpgradeItem {
                name: "Google Chrome".to_string(),
                id: "Google.Chrome".to_string(),
                installed_version: "124.0.6367.91".to_string(),
                available_version: "126.0.6478.63".to_string(),
                source: "winget".to_string(),
                selected: false,
            },
            UpgradeItem {
                name: "7-Zip".to_string(),
                id: "7zip.7zip".to_string(),
                installed_version: "23.01".to_string(),
                available_version: "24.07".to_string(),
                source: "winget".to_string(),
                selected: false,
            },
            UpgradeItem {
                name: "Visual Studio Code".to_string(),
                id: "Microsoft.VisualStudioCode".to_string(),
                installed_version: "1.88.1".to_string(),
                available_version: "1.90.0".to_string(),
                source: "winget".to_string(),
                selected: false,
            },
            UpgradeItem {
                name: "VLC media player".to_string(),
                id: "VideoLAN.VLC".to_string(),
                installed_version: "3.0.18".to_string(),
                available_version: "3.0.20".to_string(),
                source: "winget".to_string(),
                selected: false,
            },
            UpgradeItem {
                name: "Mozilla Firefox".to_string(),
                id: "Mozilla.Firefox".to_string(),
                installed_version: "115.0".to_string(),
                available_version: "127.0".to_string(),
                source: "winget".to_string(),
                selected: false,
            },
        ];

        self.terminal_lines
            .push("🎬 Testmodus: Beispiel-Updates geladen (kein echter winget-Aufruf).".to_string());
        self.terminal_lines.push(String::new());
        self.upgrade_items = demo_items;
        self.upgrades_loaded = true;
        self.page = Page::Updates;
    }

    pub(crate) fn run_search(&mut self) {
        if self.busy.is_active() {
            self.warn_busy();
            return;
        }

        let query = self.search_query.trim().to_string();
        self.search_results.clear();
        self.search_all_results.clear();
        self.search_page = 0;
        self.search_has_more = false;
        self.busy = Busy::Search;
        let tx = self.tx.clone();
        let display = if query.is_empty() {
            "$ winget search".to_string()
        } else {
            format!("$ winget search {query}")
        };
        let _ = tx.send(TerminalMsg::Started(display));

        let filter_query = query.to_lowercase();

        let lang = self.language;
        std::thread::spawn(move || {
            let mut args = vec!["search".to_string()];
            if !query.is_empty() {
                args.push(query);
            } else {
                args.push("--query".to_string());
                args.push("".to_string());
            }
            args.push("--count".to_string());
            args.push("50".to_string());
            args.push("--accept-source-agreements".to_string());
            let result = winget().args(&args).output();
            match result {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
                    let mut items = parse_package_table(&stdout);
                    if !filter_query.is_empty() {
                        items.retain(|item| item.name.to_lowercase().starts_with(&filter_query));
                    }
                    let result_count = items.len();
                    let success = output.status.success();
                    let text = if success {
                        pick(
                            lang,
                            format!("✔ Paketsuche abgeschlossen: {result_count} Treffer geladen (max. 50 pro Seite)."),
                            format!("✔ Package search finished: {result_count} results loaded (max. 50 per page)."),
                        )
                    } else {
                        let stderr = String::from_utf8_lossy(&output.stderr);
                        if stderr.trim().is_empty() {
                            pick(
                                lang,
                                format!("✖ Paketsuche fehlgeschlagen ({result_count} Treffer konnten gelesen werden)."),
                                format!("✖ Package search failed ({result_count} results could be read)."),
                            )
                        } else {
                            pick(
                                lang,
                                format!("✖ Paketsuche fehlgeschlagen: {}", stderr.trim()),
                                format!("✖ Package search failed: {}", stderr.trim()),
                            )
                        }
                    };
                    let _ = tx.send(TerminalMsg::Output { text, success });
                    let _ = tx.send(TerminalMsg::SearchResult(items));
                }
                Err(e) => {
                    let _ = tx.send(TerminalMsg::Output {
                        text: pick(
                            lang,
                            format!("Fehler beim Ausführen von winget: {e}"),
                            format!("Error running winget: {e}"),
                        ),
                        success: false,
                    });
                    let _ = tx.send(TerminalMsg::SearchResult(Vec::new()));
                }
            }
        });
    }

    pub(crate) fn run_load_installed(&mut self) {
        if self.busy.is_active() {
            self.warn_busy();
            return;
        }

        self.busy = Busy::LoadInstalled;
        let tx = self.tx.clone();
        let _ = tx.send(TerminalMsg::Started("$ winget list".to_string()));

        let lang = self.language;
        std::thread::spawn(move || {
            let result = winget().args(["list", "--accept-source-agreements"]).output();
            match result {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
                    let items = parse_package_table(&stdout);
                    let mut text = combine_output(&output);
                    if text.trim().is_empty() {
                        text = pick(lang, "(keine Ausgabe)", "(no output)").to_string();
                    }
                    let _ = tx.send(TerminalMsg::Output {
                        text,
                        success: output.status.success(),
                    });
                    let _ = tx.send(TerminalMsg::InstalledList(items));
                }
                Err(e) => {
                    let _ = tx.send(TerminalMsg::Output {
                        text: pick(
                            lang,
                            format!("Fehler beim Ausführen von winget: {e}"),
                            format!("Error running winget: {e}"),
                        ),
                        success: false,
                    });
                    let _ = tx.send(TerminalMsg::InstalledList(Vec::new()));
                }
            }
        });
    }

    pub(crate) fn run_install_search(&mut self) {
        if self.busy.is_active() {
            self.warn_busy();
            return;
        }

        let query = self.install_query.trim().to_string();
        if query.is_empty() {
            self.note(
                "⚠ Bitte zuerst einen Paketnamen oder Suchbegriff eingeben.",
                "⚠ Please enter a package name or search term first.",
            );
            return;
        }

        self.busy = Busy::InstallSearch;
        self.install_results.clear();
        self.install_all_results.clear();
        self.install_shown = 0;
        self.install_has_more = false;

        let tx = self.tx.clone();
        let display = format!("$ winget search {query}");
        let _ = tx.send(TerminalMsg::Started(display));

        let lang = self.language;
        std::thread::spawn(move || {
            let result = winget().args(["search", &query, "--accept-source-agreements"]).output();

            match result {
                Ok(output) => {
                    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
                    let items = parse_package_table(&stdout);

                    let mut text = combine_output(&output);
                    if text.trim().is_empty() {
                        text = pick(lang, "(keine Suchergebnisse)", "(no search results)").to_string();
                    }

                    let _ = tx.send(TerminalMsg::Output {
                        text,
                        success: output.status.success(),
                    });
                    let _ = tx.send(TerminalMsg::InstallSearchResult(items));
                }
                Err(e) => {
                    let _ = tx.send(TerminalMsg::Output {
                        text: pick(
                            lang,
                            format!("Fehler bei der Online-Paketsuche: {e}"),
                            format!("Error during online package search: {e}"),
                        ),
                        success: false,
                    });
                    let _ = tx.send(TerminalMsg::InstallSearchResult(Vec::new()));
                }
            }
        });
    }

    pub(crate) fn run_install(&mut self) {
        if self.busy.is_active() {
            self.warn_busy();
            return;
        }
        let query = self.install_query.trim().to_string();
        if query.is_empty() {
            self.note(
                "⚠ Bitte zuerst ein Paket eingeben, das installiert werden soll.",
                "⚠ Please enter the package to install first.",
            );
            return;
        }

        self.busy = Busy::Installing;
        let tx = self.tx.clone();
        let display = format!("$ winget install {query}");
        let _ = tx.send(TerminalMsg::Started(display));

        let lang = self.language;
        std::thread::spawn(move || {
            let _lock = change_lock(|| {
                let _ = tx.send(TerminalMsg::Info(wait_text(lang)));
            });
            let result = winget()
                .args([
                    "install",
                    &query,
                    "-e",
                    "--silent",
                    "--accept-package-agreements",
                    "--accept-source-agreements",
                    "--disable-interactivity",
                ])
                .output();

            let msg = match result {
                Ok(output) => {
                    let mut text = combine_output(&output);
                    if text.trim().is_empty() {
                        text = pick(lang, "(keine Ausgabe)", "(no output)").to_string();
                    }
                    TerminalMsg::Output {
                        text,
                        success: output.status.success(),
                    }
                }
                Err(e) => TerminalMsg::Output {
                    text: pick(
                        lang,
                        format!("Fehler bei der Installation: {e}"),
                        format!("Installation error: {e}"),
                    ),
                    success: false,
                },
            };
            let _ = tx.send(msg);
        });
    }

    pub(crate) fn run_uninstall(&mut self, id: String, name: String) {
        if self.busy.is_active() {
            self.warn_busy();
            return;
        }

        self.busy = Busy::Uninstalling;
        let tx = self.tx.clone();
        let display = format!("$ winget uninstall --id {id} -e");
        let _ = tx.send(TerminalMsg::Started(display));

        let lang = self.language;
        std::thread::spawn(move || {
            let _lock = change_lock(|| {
                let _ = tx.send(TerminalMsg::Info(wait_text(lang)));
            });
            let result = winget()
                .args([
                    "uninstall",
                    "--id",
                    &id,
                    "-e",
                    "--silent",
                    "--accept-source-agreements",
                    "--disable-interactivity",
                ])
                .output();

            let msg = match result {
                Ok(output) => {
                    let mut text = combine_output(&output);
                    if text.trim().is_empty() {
                        text = pick(
                            lang,
                            format!("(keine Ausgabe für {name})"),
                            format!("(no output for {name})"),
                        );
                    }
                    TerminalMsg::Output {
                        text,
                        success: output.status.success(),
                    }
                }
                Err(e) => TerminalMsg::Output {
                    text: pick(
                        lang,
                        format!("Fehler beim Deinstallieren von {name}: {e}"),
                        format!("Error uninstalling {name}: {e}"),
                    ),
                    success: false,
                },
            };
            let _ = tx.send(msg);
        });
    }

    pub(crate) fn run_details(&mut self) {
        if self.busy.is_active() {
            self.warn_busy();
            return;
        }
        let query = self.details_query.trim().to_string();
        if query.is_empty() {
            self.note(
                "⚠ Bitte zuerst ein Paket eingeben, dessen Details angezeigt werden sollen.",
                "⚠ Please enter the package whose details you want to see.",
            );
            return;
        }

        self.busy = Busy::Details;
        self.details_text.clear();
        let tx = self.tx.clone();
        let display = format!("$ winget show {query}");
        let _ = tx.send(TerminalMsg::Started(display));

        let lang = self.language;
        std::thread::spawn(move || {
            let result = winget().args(["show", &query, "--accept-source-agreements"]).output();
            match result {
                Ok(output) => {
                    let mut text = combine_output(&output);
                    if text.trim().is_empty() {
                        text = pick(lang, "(keine Details gefunden)", "(no details found)").to_string();
                    }
                    let _ = tx.send(TerminalMsg::DetailsResult(text.clone()));
                    let _ = tx.send(TerminalMsg::Output {
                        text,
                        success: output.status.success(),
                    });
                }
                Err(e) => {
                    let err_text = pick(
                        lang,
                        format!("Fehler beim Abrufen der Details: {e}"),
                        format!("Error fetching details: {e}"),
                    );
                    let _ = tx.send(TerminalMsg::DetailsResult(err_text.clone()));
                    let _ = tx.send(TerminalMsg::Output {
                        text: err_text,
                        success: false,
                    });
                }
            }
        });
    }

    pub(crate) fn poll_terminal_messages(&mut self, ctx: &egui::Context) {
        let mut received_any = false;
        while let Ok(msg) = self.rx.try_recv() {
            received_any = true;
            match msg {
                TerminalMsg::Started(line) => {
                    self.current_activity = Some(activity_title(&line));
                    self.terminal_lines.push(line);
                }
                TerminalMsg::Info(line) => self.terminal_lines.push(line),
                TerminalMsg::Progress { text, summary } => {
                    self.push_output_lines(&text);
                    // Mehrere Updates: jedes Paket ist eine eigene Aktivität.
                    let ok = summary.trim_start().starts_with('✔');
                    let title = summary.trim_start_matches(['✔', '✖', ' ']).to_string();
                    self.record_activity(title, ok);
                    self.current_activity = None;
                    self.terminal_lines.push(summary);
                }
                TerminalMsg::Output { text, success } => {
                    if let Some(title) = self.current_activity.take() {
                        self.record_activity(title, success);
                    }
                    self.push_output_lines(&text);
                    self.terminal_lines.push(if success {
                        self.t("✔ Befehl abgeschlossen.", "✔ Command finished.").to_string()
                    } else {
                        self.t("✖ Befehl mit Fehler beendet.", "✖ Command finished with an error.")
                            .to_string()
                    });
                    self.terminal_lines.push(String::new());
                    let finished = self.busy;
                    self.busy = Busy::Idle;
                    // Nach Änderungen an den Paketen die Zahlen neu ermitteln.
                    if matches!(finished, Busy::Installing | Busy::Uninstalling | Busy::InstallUpgrades) {
                        self.start_background_scan();
                    }
                }
                TerminalMsg::ScanDone => {
                    self.scanning = false;
                    if self.installed_loaded && self.upgrades_loaded {
                        let (installed, updates) = (self.installed_packages.len(), self.upgrade_items.len());
                        self.terminal_lines.push(pick(
                            self.language,
                            format!("Gezählt: {installed} Pakete installiert, {updates} Update(s) verfügbar."),
                            format!("Counted: {installed} packages installed, {updates} update(s) available."),
                        ));
                    }
                }
                TerminalMsg::VersionResult(version) => {
                    self.winget_version = Some(version);
                }
                TerminalMsg::UpgradeList(items) => {
                    let mut items = items;
                    // Schon gesetzte Häkchen behalten (die Liste kann sich im
                    // Hintergrund aktualisieren).
                    for item in &mut items {
                        item.selected |= self.upgrade_items.iter().any(|old| old.selected && old.id == item.id);
                    }
                    if self.pending_select_all {
                        for item in &mut items {
                            item.selected = true;
                        }
                        self.pending_select_all = false;
                    }
                    self.upgrade_items = items;
                    self.upgrades_loaded = true;
                }
                TerminalMsg::SearchResult(mut items) => {
                    items.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
                    self.search_all_results = items;
                    self.search_page = 0;
                    self.search_results = self.search_all_results.iter().take(SEARCH_PAGE_SIZE).cloned().collect();
                    self.search_has_more = self.search_all_results.len() > SEARCH_PAGE_SIZE;
                }
                TerminalMsg::InstallSearchResult(mut items) => {
                    let query_lower = self.install_query.trim().to_lowercase();
                    items.sort_by(|a, b| {
                        let a_name = a.name.to_lowercase();
                        let b_name = b.name.to_lowercase();
                        let a_starts = !query_lower.is_empty() && a_name.starts_with(&query_lower);
                        let b_starts = !query_lower.is_empty() && b_name.starts_with(&query_lower);
                        match (a_starts, b_starts) {
                            (true, false) => std::cmp::Ordering::Less,
                            (false, true) => std::cmp::Ordering::Greater,
                            _ => a_name.cmp(&b_name),
                        }
                    });

                    self.install_all_results = items;
                    self.install_shown = INSTALL_PAGE_SIZE.min(self.install_all_results.len());
                    self.install_results = self
                        .install_all_results
                        .iter()
                        .take(self.install_shown)
                        .cloned()
                        .collect();
                    self.install_has_more = self.install_all_results.len() > self.install_shown;
                }
                TerminalMsg::InstalledList(items) => {
                    self.installed_packages = items;
                    self.installed_loaded = true;
                }
                TerminalMsg::DetailsResult(text) => {
                    self.details_text = text;
                }
            }
        }
        if self.busy.is_active() || self.scanning || received_any {
            ctx.request_repaint()
        }
    }

    // ------------------------------------------------------------------
    // Kleine Helfer für die Seiten (früher direkt im Fenster-Code)
    // ------------------------------------------------------------------

    /// Zählt installierte Pakete und verfügbare Updates im Hintergrund
    /// (beim Start und nach Installationen). Blockiert die Bedienung nicht
    /// und schreibt nur eine kurze Zeile in die Konsole.
    pub(crate) fn start_background_scan(&mut self) {
        if self.scanning {
            return;
        }
        self.scanning = true;
        let tx = self.tx.clone();
        let ctx = self.egui_ctx.clone();
        std::thread::spawn(move || {
            if let Ok(output) = winget().args(["list", "--accept-source-agreements"]).output() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let _ = tx.send(TerminalMsg::InstalledList(parse_package_table(&stdout)));
            }
            if let Ok(output) = winget().args(["upgrade", "--accept-source-agreements"]).output() {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let _ = tx.send(TerminalMsg::UpgradeList(parse_upgrade_output(&stdout)));
            }
            let _ = tx.send(TerminalMsg::ScanDone);
            if let Some(ctx) = ctx {
                ctx.request_repaint();
            }
        });
    }

    /// Zeigt eine andere Seite (50er-Block) der Suchergebnisse.
    pub(crate) fn show_search_page(&mut self, page: usize) {
        self.search_page = page;
        let start = page * SEARCH_PAGE_SIZE;
        self.search_results = self
            .search_all_results
            .iter()
            .skip(start)
            .take(SEARCH_PAGE_SIZE)
            .cloned()
            .collect();
        self.search_has_more = start + self.search_results.len() < self.search_all_results.len();
    }

    /// Zeigt 10 weitere Installations-Vorschläge an.
    pub(crate) fn load_more_install_results(&mut self) {
        self.install_shown = (self.install_shown + INSTALL_PAGE_SIZE).min(self.install_all_results.len());
        self.install_results = self
            .install_all_results
            .iter()
            .take(self.install_shown)
            .cloned()
            .collect();
        self.install_has_more = self.install_all_results.len() > self.install_shown;
    }

    /// Erzeugt einen neuen Verbindungscode für diesen PC.
    pub(crate) fn regenerate_code(&mut self) {
        if let Some(agent) = &self.agent {
            let new_code = agent.new_password();
            if let crate::app::AgentStatus::Listening { password, .. } = &mut self.agent_status {
                *password = new_code;
            }
            self.note("🎲 Neuer Verbindungscode erzeugt.", "🎲 New connection code generated.");
        }
    }
}

/// Hinweis, solange eine andere Änderung an diesem PC läuft.
fn wait_text(lang: crate::i18n::Language) -> String {
    pick(
        lang,
        "⏳ Wartet, bis der laufende Auftrag an diesem PC fertig ist ...",
        "⏳ Waiting for the running job on this PC to finish ...",
    )
    .to_string()
}

/// Titel einer Aktivität aus der Startzeile ("$ winget install Git.Git" ->
/// "winget install Git.Git").
fn activity_title(line: &str) -> String {
    line.trim_start_matches('$').trim().to_string()
}
