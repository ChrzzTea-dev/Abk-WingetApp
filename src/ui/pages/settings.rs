//! Einstellungen: Darstellung, Fenster, Start mit Adminrechten, Testmodus.

use eframe::egui::{self, RichText};

use crate::app::WingetApp;
use crate::i18n::Language;
use crate::theme::{Background, Palette, DEFAULT_ACCENT};

use eframe::egui::Color32;

/// Abgestimmte Akzentfarben (statt freier Farbwahl): alle gut lesbar mit
/// weißer Schrift und passend zum Farbverlauf.
const ACCENT_PRESETS: [(Color32, &str, &str); 5] = [
    (DEFAULT_ACCENT, "Aqua (Standard)", "Aqua (default)"),
    (Color32::from_rgb(37, 99, 235), "Blau", "Blue"),
    (Color32::from_rgb(76, 160, 0), "Limette", "Lime"),
    (Color32::from_rgb(103, 80, 240), "Lila", "Purple"),
    (Color32::from_rgb(219, 39, 119), "Pink", "Pink"),
];
use crate::ui::widgets::*;

impl WingetApp {
    pub(crate) fn page_settings(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let mut dark = self.dark_mode;
        let mut fullscreen = self.fullscreen;
        let mut setup_admin = false;
        let mut remove_admin = false;
        let mut load_demo = false;

        // ---------------- Darstellung ----------------
        card(ui, p, |ui| {
            card_title(ui, p, self.t("Darstellung", "Appearance"));
            ui.add_space(8.0);
            egui::Grid::new("settings_appearance")
                .num_columns(2)
                .spacing([40.0, 16.0])
                .min_col_width(160.0)
                .show(ui, |ui| {
                    ui.label(RichText::new(self.t("Design", "Theme")).color(p.text_muted));
                    let light = self.t("Hell", "Light");
                    let dark_label = self.t("Dunkel", "Dark");
                    segmented(ui, p, &mut dark, &[(false, light), (true, dark_label)]);
                    ui.end_row();

                    ui.label(RichText::new(self.t("Akzentfarbe", "Accent color")).color(p.text_muted));
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        for (color, de, en) in ACCENT_PRESETS {
                            let name = self.t(de, en);
                            if accent_swatch(ui, p, color, self.accent_color == color)
                                .on_hover_text(name)
                                .clicked()
                            {
                                self.accent_color = color;
                            }
                        }
                    });
                    ui.end_row();

                    ui.label(RichText::new(self.t("Sprache", "Language")).color(p.text_muted));
                    segmented(
                        ui,
                        p,
                        &mut self.language,
                        &[(Language::De, "Deutsch"), (Language::En, "English")],
                    );
                    ui.end_row();

                    ui.label(RichText::new(self.t("Hintergrund", "Background")).color(p.text_muted));
                    let standard = self.t("Standard", "Standard");
                    let water = self.t("Wasser (Aero)", "Water (Aero)");
                    segmented(
                        ui,
                        p,
                        &mut self.background,
                        &[(Background::Clean, standard), (Background::Aero, water)],
                    );
                    ui.end_row();
                });

            // Nur beim Wasser-Hintergrund: Bewegung ein/aus.
            if self.background == Background::Aero {
                ui.add_space(12.0);
                toggle_row(
                    ui,
                    p,
                    self.t("Bewegtes Wasser", "Moving water"),
                    self.t(
                        "Das Lichtnetz im Wasser bewegt sich. Aus = stehendes Bild, spart etwas Rechenleistung.",
                        "The light pattern in the water moves. Off = still image, saves a little CPU.",
                    ),
                    &mut self.animate_background,
                );
            }
        });
        ui.add_space(16.0);

        // ---------------- Fenster ----------------
        card(ui, p, |ui| {
            card_title(ui, p, self.t("Fenster", "Window"));
            ui.add_space(6.0);
            toggle_row(
                ui,
                p,
                self.t("Vollbild", "Fullscreen"),
                self.t(
                    "Die App füllt den ganzen Bildschirm.",
                    "The app fills the whole screen.",
                ),
                &mut fullscreen,
            );
        });
        ui.add_space(16.0);

        // ---------------- Start mit Adminrechten (nur Windows) ----------------
        if cfg!(windows) {
            card(ui, p, |ui| {
                card_title(
                    ui,
                    p,
                    self.t(
                        "Mit Adminrechten automatisch starten",
                        "Start automatically with admin rights",
                    ),
                );
                muted(
                    ui,
                    p,
                    self.t(
                        "Einmal einrichten (eine Windows-Abfrage mit \"Ja\" bestätigen). Danach startet die App \
                         bei jeder Anmeldung mit Adminrechten - ferngesteuerte Updates laufen dann ohne \
                         Mausklick an diesem PC durch.",
                        "Set up once (confirm one Windows prompt with \"Yes\"). After that the app starts with \
                         admin rights at every sign-in - remote updates then run without any click on this PC.",
                    ),
                );
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    let busy = self.autostart_busy;
                    if self.autostart == Some(true) {
                        pill(ui, p.success, self.t("Eingerichtet", "Set up"));
                        if ui
                            .add_enabled(!busy, secondary_button(p, self.t("Entfernen", "Remove")))
                            .clicked()
                        {
                            remove_admin = true;
                        }
                    } else if ui
                        .add_enabled(!busy, primary_button(p, self.t("Einrichten …", "Set up …")))
                        .clicked()
                    {
                        setup_admin = true;
                    }
                    if busy {
                        ui.spinner();
                    }
                });
            });
            ui.add_space(16.0);
        }

        // ---------------- Testmodus ----------------
        card(ui, p, |ui| {
            card_title(ui, p, self.t("Testmodus", "Demo mode"));
            muted(
                ui,
                p,
                self.t(
                    "Lädt Beispiel-Updates (ohne echten winget-Aufruf), um die Update-Auswahl vorzuführen.",
                    "Loads sample updates (without calling winget) to demonstrate the update selection.",
                ),
            );
            ui.add_space(12.0);
            if ui
                .add_enabled(
                    !self.busy.is_active(),
                    secondary_button(p, self.t("Demo-Updates laden", "Load demo updates")),
                )
                .clicked()
            {
                load_demo = true;
            }
        });

        if dark != self.dark_mode {
            self.set_theme(dark);
        }
        if fullscreen != self.fullscreen {
            self.fullscreen = fullscreen;
            ui.ctx()
                .send_viewport_cmd(egui::ViewportCommand::Fullscreen(fullscreen));
        }
        if setup_admin {
            self.setup_autostart();
        }
        if remove_admin {
            self.teardown_autostart();
        }
        if load_demo {
            self.load_demo_upgrades();
        }
    }
}

/// Runde Farbfläche zum Auswählen; die gewählte hat einen Ring.
fn accent_swatch(ui: &mut egui::Ui, p: &Palette, color: Color32, selected: bool) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(30.0, 30.0), egui::Sense::click());
    let c = rect.center();
    if selected {
        ui.painter().circle_stroke(c, 14.0, egui::Stroke::new(2.0_f32, color));
        ui.painter().circle_filled(c, 9.5, color);
    } else {
        let r = if response.hovered() { 12.0 } else { 11.0 };
        ui.painter().circle_filled(c, r, color);
        ui.painter()
            .circle_stroke(c, r, egui::Stroke::new(1.0_f32, p.card_stroke));
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}
