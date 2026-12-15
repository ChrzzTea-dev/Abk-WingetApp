//! Remote: andere PCs steuern (Inhalt aus remote_ui.rs) und diesen PC
//! freigeben (Verbindungscode, Adminrechte).

use eframe::egui::{self, RichText};

use crate::app::{mask_code, AgentStatus, WingetApp};
use crate::i18n::pick;
use crate::theme::{semibold, Palette};
use crate::tls;
use crate::ui::widgets::*;
use crate::ui::RemoteTab;

impl WingetApp {
    pub(crate) fn page_remote(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let tabs = [
            (RemoteTab::Control, self.t("Andere PCs steuern", "Control other PCs")),
            (RemoteTab::Share, self.t("Dieser PC", "This PC")),
        ];
        segmented(ui, p, &mut self.remote_tab, &tabs);
        ui.add_space(14.0);
        match self.remote_tab {
            RemoteTab::Control => {
                let lang = self.language;
                self.remote.page_ui(ui, p, lang);
            }
            RemoteTab::Share => self.share_this_pc(ui, p),
        }
    }

    /// Diesen PC freigeben: Verbindungscode, Zertifikat, Adminrechte.
    fn share_this_pc(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let mut allow = self.allow_remote;
        let mut allow_changed = false;
        let mut copy_code: Option<String> = None;
        let mut toggle_code = false;
        let mut regen_code = false;
        let mut setup_admin = false;

        // ---------------- Dieser PC ----------------
        card(ui, p, |ui| {
            card_title(ui, p, self.t("Dieser PC", "This PC"));
            ui.add_space(6.0);
            if toggle_row(
                ui,
                p,
                self.t("Fernzugriff erlauben", "Allow remote access"),
                self.t(
                    "Ein anderer PC im Netzwerk kann diesen PC mit dem Verbindungscode steuern. Neue PCs musst du hier bestätigen.",
                    "Another PC on the network can control this PC with the connection code. New PCs need your approval here.",
                ),
                &mut allow,
            )
            .changed()
            {
                allow_changed = true;
            }
            ui.add_space(10.0);
            ui.separator();
            ui.add_space(10.0);

            match &self.agent_status {
                AgentStatus::Off => {
                    muted(
                        ui,
                        p,
                        self.t("Der Fernzugriff ist ausgeschaltet.", "Remote access is switched off."),
                    );
                }
                AgentStatus::Failed(e) => {
                    ui.label(RichText::new(e).color(p.danger));
                }
                AgentStatus::Listening {
                    ip,
                    password,
                    admin,
                    fingerprint,
                } => {
                    faint(ui, p, self.t("Verbindungscode", "Connection code"));
                    inset(ui, p, |ui| {
                        ui.horizontal(|ui| {
                            let shown = if self.show_code {
                                password.clone()
                            } else {
                                mask_code(password)
                            };
                            ui.label(RichText::new(shown).monospace().size(24.0).strong().color(p.accent));
                            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                if ui
                                    .add(secondary_button(p, self.t("Neu erzeugen", "New code")))
                                    .on_hover_text(self.t(
                                        "Erzeugt einen neuen Code. Der alte gilt dann nicht mehr.",
                                        "Generates a new code. The old one stops working.",
                                    ))
                                    .clicked()
                                {
                                    regen_code = true;
                                }
                                if ui.add(secondary_button(p, self.t("Kopieren", "Copy"))).clicked() {
                                    copy_code = Some(password.clone());
                                }
                                let label = if self.show_code {
                                    self.t("Verbergen", "Hide")
                                } else {
                                    self.t("Anzeigen", "Show")
                                };
                                if ui
                                    .add(secondary_button(p, label))
                                    .on_hover_text(
                                        self.t("Vorsicht bei Bildschirmfreigabe.", "Careful when sharing your screen."),
                                    )
                                    .clicked()
                                {
                                    toggle_code = true;
                                }
                            });
                        });
                    });
                    ui.add_space(10.0);
                    egui::Grid::new("remote_this_pc")
                        .num_columns(2)
                        .spacing([16.0, 8.0])
                        .show(ui, |ui| {
                            ui.label(RichText::new(self.t("IP-Adresse", "IP address")).color(p.text_muted));
                            ui.label(
                                RichText::new(ip.map(|ip| ip.to_string()).unwrap_or_else(|| "–".into())).color(p.text),
                            );
                            ui.end_row();
                            ui.label(RichText::new(self.t("Zertifikat", "Certificate")).color(p.text_muted))
                                .on_hover_text(self.t(
                                    "Fingerabdruck des Sicherheits-Zertifikats. Der Haupt-PC zeigt ihn nach dem \
                                 Verbinden an - beide müssen übereinstimmen.",
                                    "Fingerprint of the security certificate. The main PC shows it after \
                                 connecting - both must match.",
                                ));
                            ui.label(
                                RichText::new(tls::short_fingerprint(fingerprint))
                                    .monospace()
                                    .color(p.text),
                            );
                            ui.end_row();
                            ui.label(RichText::new(self.t("Adminrechte", "Admin rights")).color(p.text_muted));
                            ui.label(
                                RichText::new(if *admin {
                                    self.t("Ja", "Yes")
                                } else {
                                    self.t("Nein", "No")
                                })
                                .color(if *admin { p.success } else { p.warning }),
                            );
                            ui.end_row();
                        });
                    ui.add_space(8.0);
                    faint(
                        ui,
                        p,
                        self.t(
                            "Auf dem Haupt-PC unter Remote -> \"Andere PCs steuern\" diesen PC wählen und den Code eingeben.",
                            "On the main PC, open Remote -> \"Control other PCs\", pick this PC and enter the code.",
                        ),
                    );

                    if !*admin && cfg!(windows) {
                        ui.add_space(12.0);
                        tinted_card(ui, p.tint(p.warning), |ui| {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.label(
                                        RichText::new(self.t("Ohne Adminrechte", "No admin rights"))
                                            .font(semibold(15.0))
                                            .color(p.text),
                                    );
                                    muted(
                                        ui,
                                        p,
                                        self.t(
                                            "Manche ferngesteuerten Updates brauchen hier dann einen Mausklick.",
                                            "Some remote updates will then need a click on this PC.",
                                        ),
                                    );
                                });
                                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                                    if self.autostart_busy {
                                        ui.spinner();
                                    }
                                    if ui
                                        .add_enabled(
                                            !self.autostart_busy,
                                            primary_button(p, self.t("Einmalig einrichten", "Set up once")),
                                        )
                                        .on_hover_text(self.t(
                                            "Die App startet danach bei jeder Anmeldung mit Adminrechten. \
                                             Dafür einmal die Windows-Abfrage mit \"Ja\" bestätigen.",
                                            "Afterwards the app starts with admin rights at every sign-in. \
                                             Confirm the Windows prompt once with \"Yes\".",
                                        ))
                                        .clicked()
                                    {
                                        setup_admin = true;
                                    }
                                });
                            });
                        });
                    }
                }
            }
        });

        ui.add_space(16.0);

        self.trusted_card(ui, p);

        if allow_changed {
            self.set_remote_allowed(allow);
        }
        if let Some(code) = copy_code {
            ui.ctx().copy_text(code);
        }
        if toggle_code {
            self.show_code = !self.show_code;
        }
        if regen_code {
            self.regenerate_code();
        }
        if setup_admin {
            self.setup_autostart();
        }
    }

    /// Hinweisleiste über jeder Seite, solange ein anderer PC diesen PC
    /// steuert: wer, was gerade läuft und "Trennen". Gesperrt wird nichts.
    pub(crate) fn controlled_banner(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let lang = self.language;
        let Some(session) = &self.remote_session else { return };
        let detail = match (&session.current, session.ending) {
            (_, true) => pick(
                lang,
                "Wird getrennt, der laufende Schritt wird noch beendet …".to_string(),
                "Disconnecting, the current step is still finishing …".to_string(),
            ),
            (Some(current), false) => pick(lang, format!("Läuft gerade: {current}"), format!("Running: {current}")),
            (None, false) => pick(
                lang,
                format!("Verbunden von {}. Du kannst normal weiterarbeiten.", session.ip),
                format!("Connected from {}. You can keep working normally.", session.ip),
            ),
        };
        let ending = session.ending;
        let title = pick(
            lang,
            format!("{} steuert diesen PC", session.controller),
            format!("{} is controlling this PC", session.controller),
        );
        let mut end = false;
        let mut toggle_chat = false;
        tinted_card(ui, p.tint(p.warning), |ui| {
            ui.horizontal(|ui| {
                // Rechts zuerst, damit ein langer Name den Knopf nie verdrängt.
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui
                        .add_enabled(!ending, danger_button(p, self.t("Trennen", "Disconnect")))
                        .on_hover_text(self.t(
                            "Beendet die Verbindung. Wer sich gar nicht mehr verbinden soll: \
                             Remote -> Dieser PC -> Fernzugriff ausschalten oder Code neu erzeugen.",
                            "Ends the connection. To keep others out completely: \
                             Remote -> This PC -> switch off remote access or create a new code.",
                        ))
                        .clicked()
                    {
                        end = true;
                    }
                    let chat = match self.chat.unread {
                        0 => "Chat".to_string(),
                        n => format!("Chat ({n})"),
                    };
                    if ui.add_enabled(!ending, secondary_button(p, chat)).clicked() {
                        toggle_chat = true;
                    }
                    ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                        ui.spacing_mut().item_spacing.y = 2.0;
                        ui.add(egui::Label::new(RichText::new(title).font(semibold(16.0)).color(p.text)).truncate());
                        ui.add(egui::Label::new(RichText::new(detail).color(p.text_muted)).truncate());
                    });
                });
            });
        });
        ui.add_space(14.0);
        if toggle_chat {
            self.chat.open = !self.chat.open;
        }
        if end {
            self.end_remote_session();
        }
    }
}
