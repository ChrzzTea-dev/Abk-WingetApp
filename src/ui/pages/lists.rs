//! Paketlisten: exportieren und importieren.

use eframe::egui::{self, RichText};

use crate::app::{Busy, FileFormat, WingetApp};
use crate::theme::Palette;
use crate::ui::widgets::*;

impl WingetApp {
    pub(crate) fn page_lists(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let mut start_export = false;
        let mut start_import = false;

        let json = self.t("winget-Format (JSON)", "winget format (JSON)");
        let text = self.t("Textliste (eine Id pro Zeile)", "Text list (one ID per line)");

        split(ui, 0.5, 16.0, |ui, col| {
            if col == 0 {
                card(ui, p, |ui| {
                    card_title(ui, p, self.t("Exportieren", "Export"));
                    muted(
                        ui,
                        p,
                        self.t(
                            "Speichert alle installierten Pakete in einer Datei.",
                            "Saves all installed packages to a file.",
                        ),
                    );
                    ui.add_space(12.0);
                    faint(
                        ui,
                        p,
                        self.t("Zieldatei (vollständiger Pfad)", "Target file (full path)"),
                    );
                    text_field(
                        ui,
                        &mut self.export_path,
                        "C:\\Users\\…\\pakete.json",
                        ui.available_width(),
                    );
                    ui.add_space(8.0);
                    faint(ui, p, self.t("Dateiformat", "File format"));
                    segmented(
                        ui,
                        p,
                        &mut self.export_format,
                        &[(FileFormat::WingetJson, json), (FileFormat::TextList, text)],
                    );
                    ui.add_space(14.0);
                    ui.horizontal(|ui| {
                        let ready = !self.busy.is_active() && !self.export_path.trim().is_empty();
                        if ui
                            .add_enabled(ready, primary_button(p, self.t("Exportieren", "Export")))
                            .clicked()
                        {
                            start_export = true;
                        }
                        if self.busy == Busy::Export {
                            loading(ui, p, self.t("Export läuft …", "Exporting …"));
                        }
                    });
                });
            } else {
                card(ui, p, |ui| {
                    card_title(ui, p, self.t("Importieren", "Import"));
                    muted(
                        ui,
                        p,
                        self.t(
                            "Installiert alle Pakete aus einer Datei.",
                            "Installs all packages from a file.",
                        ),
                    );
                    ui.add_space(12.0);
                    faint(
                        ui,
                        p,
                        self.t("Quelldatei (vollständiger Pfad)", "Source file (full path)"),
                    );
                    text_field(
                        ui,
                        &mut self.import_path,
                        "C:\\Users\\…\\pakete.json",
                        ui.available_width(),
                    );
                    ui.add_space(8.0);
                    faint(ui, p, self.t("Dateiformat", "File format"));
                    segmented(
                        ui,
                        p,
                        &mut self.import_format,
                        &[(FileFormat::WingetJson, json), (FileFormat::TextList, text)],
                    );
                    ui.add_space(14.0);
                    ui.horizontal(|ui| {
                        let ready = !self.busy.is_active() && !self.import_path.trim().is_empty();
                        if ui
                            .add_enabled(ready, primary_button(p, self.t("Importieren", "Import")))
                            .clicked()
                        {
                            start_import = true;
                        }
                        if self.busy == Busy::Import {
                            loading(ui, p, self.t("Import läuft …", "Importing …"));
                        }
                    });
                    if self.busy == Busy::Import
                        || (!self.live_log.is_empty() && self.import_format == FileFormat::TextList)
                    {
                        ui.add_space(10.0);
                        live_log(ui, p, &self.live_log, "import_log");
                    }
                });
            }
        });

        ui.add_space(16.0);
        card(ui, p, |ui| {
            card_title(ui, p, self.t("Welches Format?", "Which format?"));
            muted(
                ui,
                p,
                self.t(
                    "Das winget-Format (JSON) ist die zuverlässigste Wahl. Die Textliste enthält eine \
                     winget-Id pro Zeile (z. B. Git.Git), Zeilen mit # sind Kommentare. Einträge ohne \
                     winget-Id (nur lokal installierte Programme) werden beim Export übersprungen.",
                    "The winget format (JSON) is the most reliable choice. The text list contains one \
                     winget ID per line (e.g. Git.Git); lines starting with # are comments. Entries \
                     without a winget ID (locally installed programs only) are skipped on export.",
                ),
            );
        });

        if start_export {
            self.run_export();
        }
        if start_import {
            self.live_log.clear();
            self.run_import();
        }
    }
}

/// Live-Ausgabe eines laufenden Vorgangs (Import, Quellen aktualisieren).
pub(crate) fn live_log(ui: &mut egui::Ui, p: &Palette, lines: &[String], id: &str) {
    egui::Frame::none()
        .fill(p.terminal)
        .rounding(10.0)
        .inner_margin(egui::Margin::same(12.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            egui::ScrollArea::vertical()
                .id_source(id)
                .max_height(200.0)
                .auto_shrink([false, true])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    if lines.is_empty() {
                        ui.label(
                            RichText::new("…")
                                .monospace()
                                .color(egui::Color32::from_rgb(150, 152, 175)),
                        );
                    }
                    for line in lines {
                        ui.label(
                            RichText::new(line)
                                .monospace()
                                .small()
                                .color(crate::theme::terminal_line_color(line)),
                        );
                    }
                });
        });
}
