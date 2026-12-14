//! Dashboard: drei Kennzahlen, Schnellaktionen, letzte Aktivitäten und
//! Systemstatus.

use eframe::egui::{self, Color32, RichText};

use crate::app::{AgentStatus, Busy, WingetApp, APP_VERSION};
use crate::clock::ago;
use crate::i18n::pick;
use crate::theme::{semibold, Palette};
use crate::ui::widgets::*;
use crate::ui::{PackagesTab, Page};

/// Zeilenhöhe in "Letzte Aktivitäten" und "Systemstatus" (gleich hoch).
const ROW_H: f32 = 40.0;

/// Was auf dem Dashboard angeklickt wurde (wird nach dem Zeichnen ausgeführt).
#[derive(Clone, Copy)]
enum Click {
    CountInstalled,
    ShowInstalled,
    CheckUpdates,
    ShowUpdates,
    OpenRemotePage,
    SearchPackages,
    InstallPackage,
    OpenRemoteWindow,
    ShowConsole,
    Download,
    Later,
}

impl WingetApp {
    pub(crate) fn page_overview(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let lang = self.language;
        let mut click: Option<Click> = None;

        // ---------------- Hinweis: neue Version ----------------
        if self.show_update {
            if let Some(info) = &self.update_info {
                tinted_card(ui, p.tint(p.accent), |ui| {
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(pick(
                                    lang,
                                    format!("Version {} ist erschienen", info.version),
                                    format!("Version {} is available", info.version),
                                ))
                                .font(semibold(17.0))
                                .color(p.text),
                            );
                            muted(
                                ui,
                                p,
                                pick(
                                    lang,
                                    format!("Du verwendest gerade Version {APP_VERSION}."),
                                    format!("You are currently using version {APP_VERSION}."),
                                ),
                            );
                            for line in crate::history::parse_release_notes(&info.notes).iter().take(4) {
                                faint(ui, p, format!("• {line}"));
                            }
                        });
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.add(secondary_button(p, self.t("Später", "Later"))).clicked() {
                                click = Some(Click::Later);
                            }
                            if ui.add(primary_button(p, self.t("Herunterladen", "Download"))).clicked() {
                                click = Some(Click::Download);
                            }
                            ui.hyperlink_to(self.t("Release-Seite", "Release page"), &info.page_url);
                        });
                    });
                });
                ui.add_space(18.0);
            }
        }

        // ---------------- Drei Kennzahlen ----------------
        let gap = 18.0;
        let stat_w = ((ui.available_width() - 2.0 * gap) / 3.0).floor();
        ui.horizontal_top(|ui| {
            ui.spacing_mut().item_spacing.x = gap;

            // Installierte Pakete
            let installed = self.installed_loaded.then(|| self.installed_packages.len().to_string());
            stat_card(
                ui,
                p,
                stat_w,
                p.accent2,
                self.t("Installierte Pakete", "Installed packages"),
                installed,
                |ui| {
                    if self.busy == Busy::LoadInstalled || (self.scanning && !self.installed_loaded) {
                        loading(ui, p, self.t("wird gezählt …", "counting …"));
                    } else if self.installed_loaded {
                        if link_button(ui, p, self.t("Liste ansehen  →", "View list  →")).clicked() {
                            click = Some(Click::ShowInstalled);
                        }
                    } else if ui
                        .add_enabled_ui(!self.busy.is_active(), |ui| {
                            link_button(ui, p, self.t("Jetzt zählen  →", "Count now  →"))
                        })
                        .inner
                        .clicked()
                    {
                        click = Some(Click::CountInstalled);
                    }
                },
            );

            // Verfügbare Updates
            let updates = self.upgrades_loaded.then(|| self.upgrade_items.len().to_string());
            stat_card(
                ui,
                p,
                stat_w,
                p.accent,
                self.t("Verfügbare Updates", "Available updates"),
                updates,
                |ui| {
                    if self.busy == Busy::ListUpgrades || (self.scanning && !self.upgrades_loaded) {
                        loading(ui, p, self.t("wird geprüft …", "checking …"));
                    } else if self.upgrades_loaded && !self.upgrade_items.is_empty() {
                        if link_button(ui, p, self.t("Updates ansehen  →", "View updates  →")).clicked() {
                            click = Some(Click::ShowUpdates);
                        }
                    } else if self.upgrades_loaded {
                        ui.horizontal(|ui| {
                            dot(ui, p.success);
                            ui.label(RichText::new(self.t("Alles aktuell", "All up to date")).color(p.text_muted));
                        });
                    } else if ui
                        .add_enabled_ui(!self.busy.is_active(), |ui| {
                            link_button(ui, p, self.t("Jetzt prüfen  →", "Check now  →"))
                        })
                        .inner
                        .clicked()
                    {
                        click = Some(Click::CheckUpdates);
                    }
                },
            );

            // Remote-Geräte
            let found = self.remote.found_pcs();
            stat_card(
                ui,
                p,
                stat_w,
                Color32::from_rgb(20, 184, 166),
                self.t("Remote-Geräte", "Remote devices"),
                Some(found.to_string()),
                |ui| {
                    ui.horizontal(|ui| {
                        let (color, text) = if let Some(host) = self.remote.connected_to() {
                            (
                                p.success,
                                pick(lang, format!("Verbunden mit {host}"), format!("Connected to {host}")),
                            )
                        } else if found > 0 {
                            (
                                p.success,
                                self.t("Im Netzwerk gefunden", "Found on the network").to_string(),
                            )
                        } else {
                            (p.text_faint, self.t("Keine gefunden", "None found").to_string())
                        };
                        dot(ui, color);
                        if ui
                            .add(
                                egui::Label::new(RichText::new(text).color(p.text_muted))
                                    .truncate()
                                    .sense(egui::Sense::click()),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .clicked()
                        {
                            click = Some(Click::OpenRemotePage);
                        }
                    });
                },
            );
        });

        ui.add_space(gap);

        // ---------------- Schnellaktionen ----------------
        card(ui, p, |ui| {
            card_title(ui, p, self.t("Schnellaktionen", "Quick actions"));
            ui.add_space(10.0);
            let gap = 16.0;
            let w = ((ui.available_width() - 3.0 * gap) / 4.0).floor();
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                let idle = !self.busy.is_active();
                let actions = [
                    (
                        self.t("Pakete suchen", "Search packages"),
                        p.accent2,
                        Click::SearchPackages,
                        true,
                    ),
                    (self.t("Installieren", "Install"), p.accent, Click::InstallPackage, true),
                    (
                        self.t("Updates prüfen", "Check updates"),
                        p.accent2,
                        Click::CheckUpdates,
                        idle,
                    ),
                    (
                        self.t("Remote öffnen", "Open remote"),
                        p.accent,
                        Click::OpenRemoteWindow,
                        true,
                    ),
                ];
                for (label, color, action, enabled) in actions {
                    if ui
                        .add_enabled_ui(enabled, |ui| quick_action(ui, p, label, color, w))
                        .inner
                        .clicked()
                    {
                        click = Some(action);
                    }
                }
            });
        });

        ui.add_space(gap);

        // ---------------- Letzte Aktivitäten + Systemstatus ----------------
        // Beide Karten gleich hoch: Höhe der höheren Karte aus dem letzten
        // Frame als Mindesthöhe für beide.
        let eq_id = ui.id().with("dashboard_bottom_height");
        let eq_target: f32 = ui.ctx().data(|d| d.get_temp(eq_id)).unwrap_or(0.0);
        let mut eq_heights = [0.0_f32; 2];
        split(ui, 0.64, gap, |ui, col| {
            if col == 0 {
                equal_card(ui, p, eq_target, &mut eq_heights[0], |ui| {
                    ui.horizontal(|ui| {
                        ui.set_min_height(30.0);
                        card_title(ui, p, self.t("Letzte Aktivitäten", "Recent activity"));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if link_button(ui, p, self.t("Alle anzeigen  →", "Show all  →")).clicked() {
                                click = Some(Click::ShowConsole);
                            }
                        });
                    });
                    ui.add_space(6.0);
                    if self.activities.is_empty() {
                        ui.set_min_height(4.0 * ROW_H + 3.0 + 6.0);
                        empty_state(
                            ui,
                            p,
                            self.t("Noch nichts passiert", "Nothing happened yet"),
                            self.t(
                                "Hier erscheinen Installationen, Updates und andere Vorgänge.",
                                "Installs, updates and other operations appear here.",
                            ),
                        );
                        return;
                    }
                    for (i, activity) in self.activities.iter().take(4).enumerate() {
                        if i > 0 {
                            separator_line(ui, p);
                        }
                        ui.horizontal(|ui| {
                            ui.set_min_height(ROW_H);
                            let time_w = 120.0;
                            let pill_w = 120.0;
                            let title_w = (ui.available_width() - time_w - pill_w - 20.0).max(80.0);
                            ui.allocate_ui_with_layout(
                                egui::vec2(title_w, ROW_H),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.add(egui::Label::new(RichText::new(&activity.title).color(p.text)).truncate())
                                        .on_hover_text(&activity.title);
                                },
                            );
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.allocate_ui_with_layout(
                                    egui::vec2(pill_w, ROW_H),
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if activity.success {
                                            pill(ui, p.success, self.t("Erfolgreich", "Successful"));
                                        } else {
                                            pill(ui, p.danger, self.t("Fehler", "Failed"));
                                        }
                                    },
                                );
                                ui.add(
                                    egui::Label::new(RichText::new(ago(activity.at, lang)).color(p.text_faint))
                                        .truncate(),
                                );
                            });
                        });
                    }
                });
            } else {
                equal_card(ui, p, eq_target, &mut eq_heights[1], |ui| {
                    // Gleicher Aufbau wie "Letzte Aktivitäten": Kopf, dann
                    // Zeilen gleicher Höhe mit Trennlinien.
                    ui.horizontal(|ui| {
                        ui.set_min_height(30.0);
                        card_title(ui, p, self.t("Systemstatus", "System status"));
                    });
                    ui.add_space(6.0);
                    let winget_ok = self
                        .winget_version
                        .as_deref()
                        .is_some_and(|v| v != "nicht gefunden" && v != "unbekannt");
                    let agent_ok = matches!(self.agent_status, AgentStatus::Listening { .. });
                    let admin = matches!(self.agent_status, AgentStatus::Listening { admin: true, .. })
                        || crate::protocol::is_elevated();
                    let busy = self.busy.is_active() || self.scanning;
                    let rows: [(Color32, &str, String); 4] = [
                        (
                            if winget_ok { p.success } else { p.warning },
                            "winget",
                            match (&self.winget_version, winget_ok) {
                                (Some(v), true) => v.trim_start_matches('v').to_string(),
                                (None, _) => "…".to_string(),
                                _ => self.t("Nicht gefunden", "Not found").to_string(),
                            },
                        ),
                        (
                            if self.remote_session.is_some() {
                                p.warning
                            } else if agent_ok {
                                p.success
                            } else {
                                p.text_faint
                            },
                            self.t("Remote-Agent", "Remote agent"),
                            match (&self.remote_session, &self.agent_status) {
                                (Some(_), _) => self.t("Ferngesteuert", "Controlled"),
                                (None, AgentStatus::Listening { .. }) => self.t("Aktiv", "Active"),
                                (None, AgentStatus::Off) => self.t("Aus", "Off"),
                                (None, AgentStatus::Failed(_)) => self.t("Fehler", "Error"),
                            }
                            .to_string(),
                        ),
                        (
                            if admin { p.success } else { p.warning },
                            self.t("Adminrechte", "Admin rights"),
                            if admin {
                                self.t("Ja", "Yes")
                            } else {
                                self.t("Nein", "No")
                            }
                            .to_string(),
                        ),
                        (
                            if busy { p.accent } else { p.success },
                            "Status",
                            if busy {
                                self.t("Läuft …", "Running …")
                            } else {
                                self.t("Bereit", "Ready")
                            }
                            .to_string(),
                        ),
                    ];
                    for (i, (color, label, value)) in rows.into_iter().enumerate() {
                        if i > 0 {
                            separator_line(ui, p);
                        }
                        ui.horizontal(|ui| {
                            ui.set_min_height(ROW_H);
                            dot(ui, color);
                            ui.add_space(2.0);
                            ui.label(RichText::new(label).color(p.text));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                ui.add(egui::Label::new(RichText::new(value).color(p.text_muted)).truncate());
                            });
                        });
                    }
                });
            }
        });

        let eq_new = eq_heights[0].max(eq_heights[1]);
        if (eq_new - eq_target).abs() > 0.5 {
            ui.ctx().data_mut(|d| d.insert_temp(eq_id, eq_new));
            ui.ctx().request_repaint();
        }

        match click {
            Some(Click::CountInstalled) => self.run_load_installed(),
            Some(Click::ShowInstalled) => self.go_packages(PackagesTab::Uninstall),
            Some(Click::CheckUpdates) => {
                self.pending_select_all = false;
                self.go(Page::Updates);
                self.run_list_upgrades();
            }
            Some(Click::ShowUpdates) => self.go(Page::Updates),
            Some(Click::OpenRemotePage) => self.go(Page::Remote),
            Some(Click::SearchPackages) => self.go_packages(PackagesTab::Search),
            Some(Click::InstallPackage) => self.go_packages(PackagesTab::Install),
            Some(Click::OpenRemoteWindow) => self.remote.open = true,
            Some(Click::ShowConsole) => self.console_open = true,
            Some(Click::Download) => {
                if let Some(info) = &self.update_info {
                    ui.ctx().open_url(egui::OpenUrl::new_tab(&info.download_url));
                }
                self.show_update = false;
            }
            Some(Click::Later) => self.show_update = false,
            None => {}
        }
    }
}

/// Kennzahl-Karte: farbige Marke und Titel, darunter große Zahl und eine
/// Zeile. Bricht bei schmalen Fenstern sauber um statt zu überlappen.
fn stat_card(
    ui: &mut egui::Ui,
    p: &Palette,
    width: f32,
    color: Color32,
    title: &str,
    value: Option<String>,
    footer: impl FnOnce(&mut egui::Ui),
) {
    ui.allocate_ui_with_layout(egui::vec2(width, 0.0), egui::Layout::top_down(egui::Align::Min), |ui| {
        ui.set_width(width);
        glass_show(ui, p, 22.0, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                // Farbige Kachel als ruhige Marke (statt eines Icons).
                let (rect, _) = ui.allocate_exact_size(egui::vec2(40.0, 40.0), egui::Sense::hover());
                ui.painter().rect_filled(rect, 12.0, p.tint(color));
                ui.painter().rect_filled(
                    egui::Rect::from_center_size(rect.center(), egui::vec2(14.0, 14.0)),
                    4.0,
                    color,
                );
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(title).font(semibold(17.0)).color(p.text)).wrap());
            });
            ui.add_space(4.0);
            let value = value.unwrap_or_else(|| "–".to_string());
            ui.label(RichText::new(value).font(semibold(42.0)).color(p.text));
            ui.horizontal(|ui| {
                ui.set_min_height(26.0);
                footer(ui);
            });
        });
    });
}

/// Karte, die mindestens `target` hoch ist; ihre eigene (natürliche) Höhe
/// landet in `natural`. So lassen sich zwei Karten gleich hoch machen.
fn equal_card<R>(
    ui: &mut egui::Ui,
    p: &Palette,
    target: f32,
    natural: &mut f32,
    add_contents: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    card(ui, p, |ui| {
        let inner = add_contents(ui);
        *natural = ui.min_rect().height();
        ui.set_min_height(target);
        inner
    })
}

/// Feine Trennlinie zwischen Tabellenzeilen.
fn separator_line(ui: &mut egui::Ui, p: &Palette) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, 0.0, p.border);
}
