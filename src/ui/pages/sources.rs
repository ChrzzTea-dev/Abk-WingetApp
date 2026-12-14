//! Quellen: Paketlisten der winget-Quellen aktualisieren und anzeigen.

use eframe::egui;

use crate::app::{Busy, WingetApp};
use crate::theme::Palette;
use crate::ui::pages::lists::live_log;
use crate::ui::widgets::*;
use crate::winget::SOURCE_LIST_COMMAND;

impl WingetApp {
    pub(crate) fn page_sources(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let mut update = false;
        let mut list = false;

        split(ui, 0.62, 16.0, |ui, col| {
            if col == 0 {
                card(ui, p, |ui| {
                    card_title(ui, p, self.t("Quellen aktualisieren", "Update sources"));
                    muted(
                        ui,
                        p,
                        self.t(
                            "Lädt die Paketlisten aller eingerichteten Quellen (z. B. winget, msstore) neu.",
                            "Reloads the package lists of all configured sources (e.g. winget, msstore).",
                        ),
                    );
                    ui.add_space(14.0);
                    if ui
                        .add_enabled(
                            !self.busy.is_active(),
                            primary_button(p, self.t("Jetzt aktualisieren", "Update now")),
                        )
                        .clicked()
                    {
                        update = true;
                    }
                    if self.busy == Busy::SourceUpdate {
                        ui.add_space(10.0);
                        ui.add(
                            egui::ProgressBar::new(0.0)
                                .animate(true)
                                .rounding(6.0)
                                .text(self.t("Quellen werden aktualisiert …", "Updating sources …")),
                        );
                    }
                    if self.busy == Busy::SourceUpdate || !self.live_log.is_empty() {
                        ui.add_space(10.0);
                        live_log(ui, p, &self.live_log, "source_log");
                    }
                });
            } else {
                card(ui, p, |ui| {
                    card_title(ui, p, self.t("Quellen anzeigen", "List sources"));
                    muted(
                        ui,
                        p,
                        self.t(
                            "Zeigt in der Ausgabe, aus welchen Quellen Pakete installiert werden können.",
                            "Shows in the output which sources packages can be installed from.",
                        ),
                    );
                    ui.add_space(14.0);
                    if ui
                        .add_enabled(
                            !self.busy.is_active(),
                            secondary_button(p, self.t("Quellen auflisten", "List sources")),
                        )
                        .clicked()
                    {
                        list = true;
                    }
                });
            }
        });

        if update {
            self.run_source_update();
        }
        if list {
            self.console_open = true;
            self.run_winget_command(&SOURCE_LIST_COMMAND);
        }
    }
}
