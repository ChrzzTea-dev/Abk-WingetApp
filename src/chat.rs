//! Kleiner Chat zwischen Haupt-PC und Ziel-PC. Läuft über dieselbe
//! verschlüsselte Verbindung; der Verlauf liegt nur im Arbeitsspeicher.

use crate::clock::now_hms;
use crate::theme::Palette;
use crate::ui::widgets::*;
use eframe::egui::{self, RichText};

/// Ältere Nachrichten fallen weg.
const MAX_LINES: usize = 200;

struct ChatLine {
    mine: bool,
    time: String,
    text: String,
}

#[derive(Default)]
pub(crate) struct Chat {
    /// Mit wem (Fingerabdruck) - bei einem anderen PC beginnt der Verlauf neu.
    partner: String,
    lines: Vec<ChatLine>,
    input: String,
    pub(crate) unread: usize,
    /// Nur am Ziel-PC: Chat-Fenster offen?
    pub(crate) open: bool,
}

impl Chat {
    pub(crate) fn start(&mut self, partner: &str) {
        if self.partner != partner {
            *self = Self {
                partner: partner.to_string(),
                ..Self::default()
            };
        }
    }

    fn push(&mut self, mine: bool, text: String) {
        if self.lines.len() >= MAX_LINES {
            self.lines.remove(0);
        }
        self.lines.push(ChatLine {
            mine,
            time: now_hms()[..5].to_string(),
            text,
        });
    }

    pub(crate) fn received(&mut self, text: String) {
        self.push(false, text);
        self.unread += 1;
    }

    pub(crate) fn sent(&mut self, text: String) {
        self.push(true, text);
        self.input.clear();
    }

    /// Zeichnet Verlauf und Eingabe. Liefert den Text, der gesendet werden soll;
    /// nach erfolgreichem Senden [`Chat::sent`] aufrufen.
    pub(crate) fn ui(&mut self, ui: &mut egui::Ui, p: &Palette, en: bool, partner: &str, height: f32) -> Option<String> {
        self.unread = 0;
        egui::ScrollArea::vertical()
            .id_source("chat_lines")
            .max_height(height)
            .min_scrolled_height(height)
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show(ui, |ui| {
                if self.lines.is_empty() {
                    empty_state(
                        ui,
                        p,
                        if en { "No messages yet" } else { "Noch keine Nachrichten" },
                        if en {
                            "Messages are encrypted and not saved."
                        } else {
                            "Nachrichten sind verschlüsselt und werden nicht gespeichert."
                        },
                    );
                }
                for line in &self.lines {
                    let who = match (line.mine, en) {
                        (true, true) => "You",
                        (true, false) => "Du",
                        _ => partner,
                    };
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(who).strong().color(if line.mine { p.text } else { link_color(p) }));
                        faint(ui, p, line.time.as_str());
                    });
                    ui.add(egui::Label::new(RichText::new(&line.text).color(p.text)).wrap());
                    ui.add_space(8.0);
                }
            });
        ui.add_space(8.0);
        let mut send = false;
        ui.horizontal(|ui| {
            let width = (ui.available_width() - 130.0).max(120.0);
            let field = ui.add(
                egui::TextEdit::singleline(&mut self.input)
                    .id_source("chat_input")
                    .char_limit(crate::protocol::MAX_CHAT_CHARS)
                    .hint_text(if en { "Message …" } else { "Nachricht …" })
                    .desired_width(width)
                    .margin(egui::Margin::symmetric(12.0, 9.0)),
            );
            if field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                send = true;
                field.request_focus();
            }
            let can = !self.input.trim().is_empty();
            if ui
                .add_enabled(can, primary_button(p, if en { "Send" } else { "Senden" }))
                .clicked()
            {
                send = true;
            }
        });
        if send {
            crate::protocol::clean_chat(&self.input)
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn history_is_per_partner_and_limited() {
        let mut chat = Chat::default();
        chat.start("aa");
        for i in 0..(MAX_LINES + 5) {
            chat.received(i.to_string());
        }
        assert_eq!(chat.lines.len(), MAX_LINES);
        assert_eq!(chat.lines[0].text, "5");
        chat.start("aa"); // gleicher PC verbindet sich neu
        assert_eq!(chat.lines.len(), MAX_LINES);
        chat.start("bb");
        assert!(chat.lines.is_empty() && chat.unread == 0);
    }
}
