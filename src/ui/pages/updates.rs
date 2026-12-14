//! Updates: verfügbare Aktualisierungen ermitteln, auswählen und installieren.

use eframe::egui::{self, RichText};

use crate::app::{Busy, WingetApp};
use crate::i18n::pick;
use crate::theme::Palette;
use crate::ui::widgets::*;

impl WingetApp {
    pub(crate) fn page_updates(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let lang = self.language;
        let mut check = false;
        let mut install = false;

        card(ui, p, |ui| {
            // Kopf: Aktion links, Zähler rechts.
            ui.horizontal(|ui| {
                let idle = !self.busy.is_active();
                if ui
                    .add_enabled(
                        idle,
                        primary_button(p, self.t("Nach Updates suchen", "Check for updates")),
                    )
                    .clicked()
                {
                    check = true;
                }
                if !self.upgrade_items.is_empty() {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let selected = self.upgrade_items.iter().filter(|i| i.selected).count();
                        muted(
                            ui,
                            p,
                            pick(
                                lang,
                                format!("{selected} von {} ausgewählt", self.upgrade_items.len()),
                                format!("{selected} of {} selected", self.upgrade_items.len()),
                            ),
                        );
                    });
                }
            });
            ui.add_space(14.0);

            if self.busy == Busy::ListUpgrades {
                loading(ui, p, self.t("Updates werden ermittelt …", "Looking for updates …"));
                return;
            }
            if self.upgrade_items.is_empty() {
                if self.upgrades_loaded {
                    empty_state(
                        ui,
                        p,
                        self.t("Keine Updates verfügbar", "No updates available"),
                        self.t(
                            "Alle Programme sind auf dem neuesten Stand.",
                            "All programs are up to date.",
                        ),
                    );
                } else {
                    empty_state(
                        ui,
                        p,
                        self.t("Noch nicht geprüft", "Not checked yet"),
                        self.t(
                            "Klicke auf \"Nach Updates suchen\". Findet winget nichts, steht der Grund in der Ausgabe.",
                            "Click \"Check for updates\". If winget finds nothing, the reason is shown in the output.",
                        ),
                    );
                }
                return;
            }

            ui.separator();
            ui.add_space(6.0);
            egui::Grid::new("updates_grid")
                .num_columns(5)
                .striped(true)
                .spacing([20.0, 10.0])
                .min_col_width(24.0)
                .show(ui, |ui| {
                    select_all_checkbox(ui, &mut self.upgrade_items);
                    table_header(ui, p, self.t("Programm", "Program"));
                    table_header(ui, p, "Id");
                    table_header(ui, p, self.t("Installiert", "Installed"));
                    table_header(ui, p, self.t("Verfügbar", "Available"));
                    ui.end_row();
                    for item in &mut self.upgrade_items {
                        ui.checkbox(&mut item.selected, "");
                        ui.label(RichText::new(&item.name).color(p.text));
                        ui.label(RichText::new(&item.id).small().color(p.text_faint));
                        ui.label(RichText::new(&item.installed_version).color(p.text_muted));
                        ui.label(RichText::new(&item.available_version).color(p.success));
                        ui.end_row();
                    }
                });

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(10.0);

            let selected = self.upgrade_items.iter().filter(|i| i.selected).count();
            ui.horizontal(|ui| {
                let text = pick(
                    lang,
                    format!("{selected} Update(s) installieren"),
                    format!("Install {selected} update(s)"),
                );
                if ui
                    .add_enabled(selected > 0 && !self.busy.is_active(), primary_button(p, text))
                    .clicked()
                {
                    install = true;
                }
                if self.busy == Busy::InstallUpgrades {
                    ui.add_space(6.0);
                    loading(
                        ui,
                        p,
                        self.t(
                            "Updates werden installiert - Fortschritt siehe Ausgabe",
                            "Installing updates - see output for progress",
                        ),
                    );
                }
            });
        });

        if check {
            self.pending_select_all = false;
            self.run_list_upgrades();
        }
        if install {
            self.console_open = true;
            self.install_selected_upgrades();
        }
    }
}
