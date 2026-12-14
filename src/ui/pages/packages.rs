//! Pakete: Suchen, Installieren, installierte Pakete (Deinstallieren) und
//! Details - als Unterbereiche einer Seite.

use eframe::egui::{self, RichText};

use crate::app::{Busy, WingetApp};
use crate::i18n::pick;
use crate::parse::{INSTALL_PAGE_SIZE, SEARCH_PAGE_SIZE};
use crate::theme::Palette;
use crate::ui::widgets::*;
use crate::ui::PackagesTab;

impl WingetApp {
    pub(crate) fn page_packages(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let tabs = [
            (PackagesTab::Search, self.t("Suchen", "Search")),
            (PackagesTab::Install, self.t("Installieren", "Install")),
            (PackagesTab::Uninstall, self.t("Deinstallieren", "Uninstall")),
            (PackagesTab::Details, self.t("Details", "Details")),
        ];
        segmented(ui, p, &mut self.packages_tab, &tabs);
        ui.add_space(14.0);

        match self.packages_tab {
            PackagesTab::Search => self.tab_search(ui, p),
            PackagesTab::Install => self.tab_install(ui, p),
            PackagesTab::Uninstall => self.tab_uninstall(ui, p),
            PackagesTab::Details => self.tab_details(ui, p),
        }
    }

    // ------------------------------------------------------------------

    fn tab_search(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let lang = self.language;
        let mut do_search = false;
        let mut new_page: Option<usize> = None;

        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                let hint = self.t("Suchbegriff, z. B. firefox", "Search term, e.g. firefox");
                if text_field(ui, &mut self.search_query, hint, 320.0) {
                    do_search = true;
                }
                if ui
                    .add_enabled(!self.busy.is_active(), primary_button(p, self.t("Suchen", "Search")))
                    .clicked()
                {
                    do_search = true;
                }
            });
            ui.add_space(12.0);

            if self.busy == Busy::Search {
                loading(ui, p, self.t("Suche läuft …", "Searching …"));
                return;
            }
            if self.search_results.is_empty() {
                empty_state(
                    ui,
                    p,
                    self.t("Noch keine Ergebnisse", "No results yet"),
                    self.t(
                        "Suchbegriff eingeben und Enter drücken.",
                        "Enter a search term and press Enter.",
                    ),
                );
                return;
            }

            let first = self.search_page * SEARCH_PAGE_SIZE + 1;
            let last = (first - 1 + self.search_results.len()).min(self.search_all_results.len());
            faint(
                ui,
                p,
                pick(
                    lang,
                    format!(
                        "Treffer {first}-{last} von {} (alphabetisch)",
                        self.search_all_results.len()
                    ),
                    format!(
                        "Results {first}-{last} of {} (alphabetical)",
                        self.search_all_results.len()
                    ),
                ),
            );
            ui.add_space(4.0);
            package_grid(ui, p, "search_grid", self.t("Quelle", "Source"), |ui| {
                for item in &self.search_results {
                    ui.label(RichText::new(&item.name).color(p.text));
                    ui.label(RichText::new(&item.id).small().color(p.text_faint));
                    ui.label(RichText::new(&item.version).color(p.text_muted));
                    ui.label(RichText::new(&item.source).color(p.text_muted));
                    ui.end_row();
                }
            });

            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(self.search_page > 0, secondary_button(p, self.t("Zurück", "Back")))
                    .clicked()
                {
                    new_page = Some(self.search_page - 1);
                }
                if ui
                    .add_enabled(self.search_has_more, secondary_button(p, self.t("Weiter", "Next")))
                    .clicked()
                {
                    new_page = Some(self.search_page + 1);
                }
            });
        });

        if do_search {
            self.run_search();
        } else if let Some(page) = new_page {
            self.show_search_page(page);
        }
    }

    // ------------------------------------------------------------------

    fn tab_install(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let lang = self.language;
        let mut do_search = false;
        let mut do_install = false;
        let mut do_load_more = false;
        let mut pick_id: Option<String> = None;

        card(ui, p, |ui| {
            muted(
                ui,
                p,
                self.t(
                    "Paketname oder Id eingeben, online suchen und einen Vorschlag auswählen.",
                    "Enter a package name or ID, search online and pick a suggestion.",
                ),
            );
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let hint = self.t("z. B. Mozilla.Firefox", "e.g. Mozilla.Firefox");
                if text_field(ui, &mut self.install_query, hint, 320.0) {
                    do_search = true;
                }
                let ready = !self.busy.is_active() && !self.install_query.trim().is_empty();
                if ui
                    .add_enabled(ready, secondary_button(p, self.t("Online suchen", "Search online")))
                    .clicked()
                {
                    do_search = true;
                }
                if ui
                    .add_enabled(ready, primary_button(p, self.t("Installieren", "Install")))
                    .clicked()
                {
                    do_install = true;
                }
            });

            if self.busy == Busy::Installing {
                ui.add_space(10.0);
                ui.add(
                    egui::ProgressBar::new(0.0)
                        .animate(true)
                        .rounding(6.0)
                        .text(self.t("wird heruntergeladen / installiert …", "downloading / installing …")),
                );
            }
            ui.add_space(12.0);

            if self.busy == Busy::InstallSearch {
                loading(
                    ui,
                    p,
                    self.t("Pakete werden online gesucht …", "Searching packages online …"),
                );
                return;
            }
            if self.install_results.is_empty() {
                return;
            }

            faint(
                ui,
                p,
                pick(
                    lang,
                    format!(
                        "Vorschläge (passende zuerst) - {} von {}",
                        self.install_results.len(),
                        self.install_all_results.len()
                    ),
                    format!(
                        "Suggestions (best matches first) - {} of {}",
                        self.install_results.len(),
                        self.install_all_results.len()
                    ),
                ),
            );
            ui.add_space(4.0);
            egui::Grid::new("install_grid")
                .num_columns(5)
                .striped(true)
                .spacing([20.0, 10.0])
                .show(ui, |ui| {
                    table_header(ui, p, "Name");
                    table_header(ui, p, "Id");
                    table_header(ui, p, "Version");
                    table_header(ui, p, self.t("Quelle", "Source"));
                    ui.label("");
                    ui.end_row();
                    for item in &self.install_results {
                        let chosen = self.install_query.trim() == item.id;
                        ui.label(RichText::new(&item.name).color(p.text));
                        ui.label(RichText::new(&item.id).small().color(p.text_faint));
                        ui.label(RichText::new(&item.version).color(p.text_muted));
                        ui.label(RichText::new(&item.source).color(p.text_muted));
                        if chosen {
                            pill(ui, p.accent, self.t("Ausgewählt", "Selected"));
                        } else if link_button(ui, p, self.t("Auswählen", "Select")).clicked() {
                            pick_id = Some(item.id.clone());
                        }
                        ui.end_row();
                    }
                });

            ui.add_space(10.0);
            if self.install_has_more {
                let label = pick(
                    lang,
                    format!("{INSTALL_PAGE_SIZE} weitere laden"),
                    format!("Load {INSTALL_PAGE_SIZE} more"),
                );
                if ui.add(secondary_button(p, label)).clicked() {
                    do_load_more = true;
                }
            } else {
                faint(ui, p, self.t("Alle Treffer geladen.", "All results loaded."));
            }
        });

        if let Some(id) = pick_id {
            self.install_query = id;
        }
        if do_search {
            self.run_install_search();
        }
        if do_load_more {
            self.load_more_install_results();
        }
        if do_install {
            self.run_install();
        }
    }

    // ------------------------------------------------------------------

    fn tab_uninstall(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let mut load = false;
        let mut uninstall: Option<(String, String)> = None;

        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                let hint = self.t("Filtern nach Name oder Id", "Filter by name or ID");
                text_field(ui, &mut self.uninstall_query, hint, 320.0);
                let label = if self.installed_packages.is_empty() {
                    self.t("Liste laden", "Load list")
                } else {
                    self.t("Neu laden", "Reload")
                };
                if ui
                    .add_enabled(!self.busy.is_active(), primary_button(p, label))
                    .clicked()
                {
                    load = true;
                }
            });
            ui.add_space(12.0);

            if self.busy == Busy::LoadInstalled {
                loading(
                    ui,
                    p,
                    self.t("Installierte Pakete werden geladen …", "Loading installed packages …"),
                );
                return;
            }
            if self.installed_packages.is_empty() {
                empty_state(
                    ui,
                    p,
                    self.t("Noch keine Liste geladen", "No list loaded yet"),
                    self.t("Klicke auf \"Liste laden\".", "Click \"Load list\"."),
                );
                return;
            }
            if self.busy == Busy::Uninstalling {
                loading(ui, p, self.t("Deinstallation läuft …", "Uninstalling …"));
                ui.add_space(8.0);
            }

            let filter = self.uninstall_query.to_lowercase();
            let idle = !self.busy.is_active();
            // Feste Spaltenbreiten: Name und Id werden bei Bedarf gekürzt
            // (voller Text beim Darüberfahren), der Button bleibt immer ganz
            // sichtbar am rechten Rand.
            let total = ui.available_width();
            let button_w = 150.0;
            let version_w = 120.0;
            let gap = 16.0;
            let rest = (total - button_w - version_w - 3.0 * gap).max(160.0);
            let name_w = (rest * 0.55).floor();
            let id_w = rest - name_w;
            let widths = [name_w, id_w, version_w, button_w];

            let header = [("Name", true), ("Id", true), ("Version", true)];
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for (i, (text, _)) in header.iter().enumerate() {
                    cell(ui, widths[i], 24.0, |ui| table_header(ui, p, text));
                }
            });
            for item in &self.installed_packages {
                if !filter.is_empty()
                    && !item.name.to_lowercase().contains(&filter)
                    && !item.id.to_lowercase().contains(&filter)
                {
                    continue;
                }
                let (line, _) = ui.allocate_exact_size(egui::vec2(total, 1.0), egui::Sense::hover());
                ui.painter().rect_filled(line, 0.0, p.border);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = gap;
                    cell(ui, widths[0], 40.0, |ui| {
                        ui.add(egui::Label::new(RichText::new(&item.name).color(p.text)).truncate())
                            .on_hover_text(&item.name);
                    });
                    cell(ui, widths[1], 40.0, |ui| {
                        ui.add(egui::Label::new(RichText::new(&item.id).small().color(p.text_faint)).truncate())
                            .on_hover_text(&item.id);
                    });
                    cell(ui, widths[2], 40.0, |ui| {
                        ui.add(egui::Label::new(RichText::new(&item.version).color(p.text_muted)).truncate());
                    });
                    ui.allocate_ui_with_layout(
                        egui::vec2(widths[3], 40.0),
                        egui::Layout::right_to_left(egui::Align::Center),
                        |ui| {
                            if ui
                                .add_enabled(idle, danger_button(p, self.t("Deinstallieren", "Uninstall")))
                                .clicked()
                            {
                                uninstall = Some((item.id.clone(), item.name.clone()));
                            }
                        },
                    );
                });
            }
        });

        if load {
            self.run_load_installed();
        }
        if let Some((id, name)) = uninstall {
            self.run_uninstall(id, name);
        }
    }

    // ------------------------------------------------------------------

    fn tab_details(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let mut do_details = false;

        card(ui, p, |ui| {
            ui.horizontal(|ui| {
                let hint = self.t("Paketname oder Id", "Package name or ID");
                if text_field(ui, &mut self.details_query, hint, 320.0) {
                    do_details = true;
                }
                if ui
                    .add_enabled(
                        !self.busy.is_active(),
                        primary_button(p, self.t("Details anzeigen", "Show details")),
                    )
                    .clicked()
                {
                    do_details = true;
                }
            });
            ui.add_space(12.0);

            if self.busy == Busy::Details {
                loading(ui, p, self.t("Details werden abgerufen …", "Fetching details …"));
            } else if self.details_text.is_empty() {
                empty_state(
                    ui,
                    p,
                    self.t("Noch keine Details", "No details yet"),
                    self.t("Paket eingeben und Enter drücken.", "Enter a package and press Enter."),
                );
            } else {
                inset(ui, p, |ui| {
                    ui.label(RichText::new(&self.details_text).monospace().color(p.text));
                });
            }
        });

        if do_details {
            self.run_details();
        }
    }
}

/// Tabelle mit den Spalten Name, Id, Version, Quelle.
fn package_grid(ui: &mut egui::Ui, p: &Palette, id: &str, source_label: &str, rows: impl FnOnce(&mut egui::Ui)) {
    egui::Grid::new(id)
        .num_columns(4)
        .striped(true)
        .spacing([20.0, 10.0])
        .show(ui, |ui| {
            table_header(ui, p, "Name");
            table_header(ui, p, "Id");
            table_header(ui, p, "Version");
            table_header(ui, p, source_label);
            ui.end_row();
            rows(ui);
        });
}

/// Tabellenzelle mit fester Breite (Inhalt links, vertikal mittig).
fn cell(ui: &mut egui::Ui, width: f32, height: f32, add: impl FnOnce(&mut egui::Ui)) {
    ui.allocate_ui_with_layout(
        egui::vec2(width, height),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            ui.set_width(width);
            ui.set_min_height(height);
            add(ui);
        },
    );
}
