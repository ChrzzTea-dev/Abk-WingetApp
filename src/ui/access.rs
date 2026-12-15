//! Verbindungsanfrage ("X möchte diesen PC steuern") und Chat-Fenster am
//! Ziel-PC. Beide liegen über allen Seiten.

use eframe::egui::{self, RichText};
use std::time::Duration;

use crate::app::WingetApp;
use crate::i18n::{pick, Language};
use crate::protocol::APPROVAL_TIMEOUT;
use crate::theme::{semibold, Palette};
use crate::tls;
use crate::ui::widgets::*;

/// So lange sind die Knöpfe gesperrt, damit ein Klick, der gerade etwas
/// anderem galt, nicht aus Versehen zustimmt.
const GUARD: Duration = Duration::from_millis(800);

enum Answer {
    Once,
    Always,
    Deny,
}

impl WingetApp {
    pub(crate) fn access_request_dialog(&mut self, ctx: &egui::Context, p: &Palette) {
        let Some(request) = &self.access_request else { return };
        let lang = self.language;
        let age = request.since.elapsed();
        let left = APPROVAL_TIMEOUT.saturating_sub(age).as_secs();
        ctx.request_repaint_after(Duration::from_millis(200));
        let mut answer = None;
        egui::Window::new("access_request")
            .title_bar(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.set_width(520.0);
                ui.add(
                    egui::Label::new(
                        RichText::new(pick(
                            lang,
                            format!("{} möchte diesen PC steuern", request.controller),
                            format!("{} wants to control this PC", request.controller),
                        ))
                        .font(semibold(20.0))
                        .color(p.text),
                    )
                    .wrap(),
                );
                ui.add_space(4.0);
                muted(
                    ui,
                    p,
                    self.t(
                        "Wer zustimmt, erlaubt dem anderen PC, hier Programme zu installieren, zu \
                         aktualisieren und zu entfernen. Im Zweifel ablehnen.",
                        "If you agree, the other PC can install, update and remove programs here. \
                         If in doubt, deny.",
                    ),
                );
                ui.add_space(10.0);
                egui::Grid::new("access_request_info")
                    .num_columns(2)
                    .spacing([16.0, 6.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new(self.t("IP-Adresse", "IP address")).color(p.text_muted));
                        ui.label(RichText::new(request.ip.to_string()).color(p.text));
                        ui.end_row();
                        ui.label(RichText::new(self.t("Zertifikat", "Certificate")).color(p.text_muted));
                        ui.label(
                            RichText::new(tls::short_fingerprint(&request.fingerprint))
                                .monospace()
                                .color(p.text),
                        )
                        .on_hover_text(self.t(
                            "Der andere PC zeigt beim Warten dieselben Zeichen an.",
                            "The other PC shows the same characters while waiting.",
                        ));
                        ui.end_row();
                    });
                ui.add_space(14.0);
                ui.add_enabled_ui(age >= GUARD, |ui| {
                    ui.horizontal(|ui| {
                        if ui.add(primary_button(p, self.t("Einmal erlauben", "Allow once"))).clicked() {
                            answer = Some(Answer::Once);
                        }
                        if ui
                            .add(secondary_button(p, self.t("Immer erlauben", "Always allow")))
                            .on_hover_text(self.t(
                                "Dieser PC darf sich künftig ohne Nachfrage verbinden, auch wenn \
                                 niemand hier ist. Entziehen: Remote -> Dieser PC.",
                                "This PC may connect without asking in future, even if nobody is \
                                 here. To revoke: Remote -> This PC.",
                            ))
                            .clicked()
                        {
                            answer = Some(Answer::Always);
                        }
                        if ui.add(danger_button(p, self.t("Ablehnen", "Deny"))).clicked() {
                            answer = Some(Answer::Deny);
                        }
                    });
                });
                ui.add_space(6.0);
                faint(
                    ui,
                    p,
                    pick(
                        lang,
                        format!("Ohne Antwort wird in {left} Sekunden abgelehnt."),
                        format!("Denied automatically in {left} seconds."),
                    ),
                );
            });
        if let Some(answer) = answer {
            self.answer_access_request(answer);
        }
    }

    fn answer_access_request(&mut self, answer: Answer) {
        let Some(request) = self.access_request.take() else { return };
        let allow = !matches!(answer, Answer::Deny);
        let taken = self.agent.as_ref().is_some_and(|a| a.answer_request(request.id, allow));
        // Nur merken, wenn die Anfrage wirklich noch offen war.
        if taken && matches!(answer, Answer::Always) {
            match self.trusted.add(&request.fingerprint, &request.controller) {
                Ok(()) => self.terminal_lines.push(pick(
                    self.language,
                    format!(
                        "{} darf sich ab jetzt ohne Nachfrage verbinden. Entziehen: Remote -> Dieser PC.",
                        request.controller
                    ),
                    format!(
                        "{} may now connect without asking. To revoke: Remote -> This PC.",
                        request.controller
                    ),
                )),
                Err(e) => self.terminal_lines.push(pick(
                    self.language,
                    format!("⚠ \"Immer erlauben\" konnte nicht gespeichert werden und gilt nur bis zum Beenden: {e}"),
                    format!("⚠ \"Always allow\" could not be saved and only lasts until you quit: {e}"),
                )),
            }
        }
    }

    /// Liste unter Remote -> Dieser PC.
    pub(crate) fn trusted_card(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let list = self.trusted.list();
        let mut revoke = None;
        card(ui, p, |ui| {
            card_title(ui, p, self.t("Dauerhaft erlaubte PCs", "Always allowed PCs"));
            ui.add_space(4.0);
            muted(
                ui,
                p,
                if list.is_empty() {
                    self.t(
                        "Noch keine. Möchte sich ein anderer PC verbinden, wirst du hier am PC gefragt.",
                        "None yet. If another PC wants to connect, you will be asked on this PC.",
                    )
                } else {
                    self.t(
                        "Diese PCs dürfen sich mit dem Verbindungscode ohne Nachfrage verbinden.",
                        "These PCs may connect with the connection code without asking.",
                    )
                },
            );
            for pc in &list {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add(danger_button(p, self.t("Entziehen", "Revoke")))
                            .on_hover_text(self.t(
                                "Ab sofort wird wieder nachgefragt. Eine laufende Verbindung wird getrennt.",
                                "You will be asked again from now on. A running connection is closed.",
                            ))
                            .clicked()
                        {
                            revoke = Some(pc.fingerprint.clone());
                        }
                        ui.label(
                            RichText::new(tls::short_fingerprint(&pc.fingerprint))
                                .monospace()
                                .color(p.text_muted),
                        );
                        ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                            ui.add(egui::Label::new(RichText::new(&pc.name).color(p.text)).truncate());
                        });
                    });
                });
            }
        });
        if let Some(fingerprint) = revoke {
            if let Err(e) = self.trusted.remove(&fingerprint) {
                self.terminal_lines.push(pick(
                    self.language,
                    format!("⚠ Die Änderung gilt, konnte aber nicht gespeichert werden: {e}"),
                    format!("⚠ The change is active but could not be saved: {e}"),
                ));
            }
            if self.agent.as_ref().is_some_and(|a| a.is_connected_to(&fingerprint)) {
                self.end_remote_session();
            }
        }
    }

    /// Chat am Ziel-PC, solange ein Haupt-PC verbunden ist.
    pub(crate) fn chat_window(&mut self, ctx: &egui::Context, p: &Palette) {
        let Some(session) = &self.remote_session else { return };
        if !self.chat.open {
            return;
        }
        let en = self.language == Language::En;
        let partner = session.controller.clone();
        let mut open = true;
        let mut send = None;
        egui::Window::new(RichText::new(format!("Chat: {partner}")).font(semibold(16.0)))
            .id(egui::Id::new("session_chat"))
            .open(&mut open)
            .anchor(egui::Align2::RIGHT_BOTTOM, egui::vec2(-24.0, -24.0))
            .collapsible(false)
            .resizable(false)
            .show(ctx, |ui| {
                ui.set_width(420.0);
                send = self.chat.ui(ui, p, en, &partner, 240.0);
            });
        self.chat.open = open;
        if let Some(text) = send {
            if self.agent.as_ref().is_some_and(|a| a.send_chat(text.clone())) {
                self.chat.sent(text);
            } else {
                self.note("⚠ Nachricht konnte nicht gesendet werden.", "⚠ Message could not be sent.");
            }
        }
    }
}
