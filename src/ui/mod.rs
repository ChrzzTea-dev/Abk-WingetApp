//! Oberfläche: Seitenleiste links, Kopfzeile, Seiten und Aktivitätskonsole.
//! Jede Seite liegt in einer eigenen Datei unter `ui/pages/`.

mod access;
mod console;
mod pages;
pub(crate) mod widgets;

use eframe::egui::{self, Color32, RichText, Stroke};
use std::time::Duration;

use crate::app::{WingetApp, APP_NAME, APP_VERSION};
use crate::i18n::pick;
use crate::theme::{self, semibold, with_alpha, Palette};
use widgets::{dot, nav_item, pill, text_field};

/// Die Seiten der App (Navigation links).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Page {
    Overview,
    Packages,
    Updates,
    History,
    Remote,
    Settings,
    Help,
}

/// Unterbereiche der Seite "Remote".
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum RemoteTab {
    /// Andere PCs im Netzwerk steuern.
    Control,
    /// Diesen PC freigeben (Verbindungscode, Adminrechte).
    Share,
}

/// Unterbereiche der Seite "Pakete".
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum PackagesTab {
    Search,
    Install,
    Uninstall,
    Details,
}

impl Page {
    /// Titel und Untertitel für die Kopfzeile.
    fn title(self, app: &WingetApp) -> (&'static str, &'static str) {
        match self {
            Page::Overview => (
                "Dashboard",
                app.t(
                    "Deine Windows-Paketverwaltung auf einen Blick",
                    "Your Windows package management at a glance",
                ),
            ),
            Page::Packages => (
                app.t("Pakete", "Packages"),
                app.t(
                    "Programme suchen, installieren und entfernen",
                    "Search, install and remove programs",
                ),
            ),
            Page::Updates => (
                app.t("Updates", "Updates"),
                app.t("Programme auf diesem PC aktualisieren", "Update programs on this PC"),
            ),
            Page::History => (
                app.t("Versionshistorie", "Version history"),
                app.t(
                    "Alle bisherigen Versionen dieser App",
                    "All previous versions of this app",
                ),
            ),
            Page::Remote => (
                "Remote",
                app.t(
                    "Diesen PC freigeben oder andere PCs im Netzwerk steuern",
                    "Share this PC or control other PCs on the network",
                ),
            ),
            Page::Settings => (
                app.t("Einstellungen", "Settings"),
                app.t("Darstellung, Fenster und Start", "Appearance, window and startup"),
            ),
            Page::Help => (
                app.t("Hilfe", "Help"),
                app.t("So funktioniert die App", "How the app works"),
            ),
        }
    }
}

impl eframe::App for WingetApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.show(ctx);
    }
}

impl WingetApp {
    /// Zeichnet ein Bild der ganzen App (eigene Funktion, damit Tests sie ohne
    /// Fenster aufrufen können).
    fn show(&mut self, ctx: &egui::Context) {
        let mut p = Palette::new(self.dark_mode, self.accent_color).with_background(self.background);
        if self.background == theme::Background::Aero && self.animate_background {
            // Bewegtes Wasser: ca. 25 Bilder pro Sekunde.
            p.time = ctx.input(|i| i.time) as f32;
            ctx.request_repaint_after(Duration::from_millis(40));
        }
        theme::apply_style(ctx, &p, self.font_size);
        theme::paint_background(ctx, &p);
        self.poll_terminal_messages(ctx);
        self.poll_agent_events(ctx);
        self.poll_autostart(ctx);
        self.poll_update();

        // Remote-Steuerung: Ereignisse verarbeiten, Meldungen in die Konsole.
        if self.remote.open {
            self.remote.open = false;
            self.remote_tab = RemoteTab::Control;
            self.page = Page::Remote;
        }
        let remote_visible = self.page == Page::Remote && self.remote_tab == RemoteTab::Control;
        self.remote.tick(ctx, remote_visible);
        for line in self.remote.take_log() {
            self.terminal_lines.push(line);
        }
        // "vor X Min." bei den Aktivitäten aktuell halten.
        ctx.request_repaint_after(Duration::from_secs(30));

        self.sidebar(ctx, &p);
        self.console_panel(ctx, &p);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(Color32::TRANSPARENT)
                    .inner_margin(egui::Margin {
                        left: 30.0,
                        right: 30.0,
                        top: 26.0,
                        bottom: 8.0,
                    }),
            )
            .show(ctx, |ui| {
                self.controlled_banner(ui, &p);
                self.header(ui, &p);
                ui.add_space(22.0);
                egui::ScrollArea::vertical()
                    .id_source(("page", self.page as u8))
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        // Platz für die Schatten der Karten.
                        ui.add_space(2.0);
                        self.show_page(ui, &p);
                        ui.add_space(16.0);
                    });
            });

        // Rückfrage "Konsole leeren?" - bleibt ein kleines Dialogfenster.
        if self.show_confirm_clear {
            self.confirm_clear_dialog(ctx, &p);
        }

        self.chat_window(ctx, &p);
        self.access_request_dialog(ctx, &p);

        self.save_settings_if_changed();
    }
}

impl WingetApp {
    /// Wechselt die Seite.
    pub(crate) fn go(&mut self, page: Page) {
        self.page = page;
    }

    /// Wechselt auf "Pakete" in den gewünschten Unterbereich.
    pub(crate) fn go_packages(&mut self, tab: PackagesTab) {
        self.packages_tab = tab;
        self.go(Page::Packages);
    }

    fn show_page(&mut self, ui: &mut egui::Ui, p: &Palette) {
        match self.page {
            Page::Overview => self.page_overview(ui, p),
            Page::Packages => self.page_packages(ui, p),
            Page::Updates => self.page_updates(ui, p),
            Page::History => self.page_history(ui, p),
            Page::Remote => self.page_remote(ui, p),
            Page::Settings => self.page_settings(ui, p),
            Page::Help => self.page_help(ui, p),
        }
    }

    // ------------------------------------------------------------------
    // Seitenleiste
    // ------------------------------------------------------------------

    fn sidebar(&mut self, ctx: &egui::Context, p: &Palette) {
        egui::SidePanel::left("nav")
            .resizable(false)
            .exact_width(250.0)
            .show_separator_line(false)
            .frame(
                egui::Frame::none()
                    .fill(p.sidebar)
                    .stroke(Stroke::new(1.0_f32, p.card_stroke))
                    .inner_margin(egui::Margin {
                        left: 18.0,
                        right: 18.0,
                        top: 28.0,
                        bottom: 20.0,
                    }),
            )
            .show(ctx, |ui| {
                // Marke: Akzent-Kachel + Name + Version.
                ui.horizontal(|ui| {
                    ui.add_space(6.0);
                    let (rect, _) = ui.allocate_exact_size(egui::vec2(42.0, 42.0), egui::Sense::hover());
                    if let Some(icon) = &self.app_icon {
                        egui::Image::new((icon.id(), rect.size())).paint_at(ui, rect);
                    } else {
                        ui.painter().rect_filled(rect, 12.0, p.accent);
                    }
                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 0.0;
                        ui.label(RichText::new(APP_NAME).font(semibold(18.0)).color(p.text));
                        ui.label(RichText::new(format!("v{APP_VERSION}")).color(p.text_muted));
                    });
                });
                ui.add_space(34.0);

                let update_count = self.upgrade_items.len();
                let items = [
                    (Page::Overview, "Dashboard", None),
                    (Page::Packages, self.t("Pakete", "Packages"), None),
                    (Page::Updates, self.t("Updates", "Updates"), Some(update_count)),
                    (Page::History, self.t("Versionshistorie", "Version history"), None),
                    (Page::Remote, "Remote", Some(self.remote.unread_chat())),
                    (Page::Settings, self.t("Einstellungen", "Settings"), None),
                ];

                ui.scope(|ui| {
                    ui.spacing_mut().item_spacing.y = 6.0;
                    for (page, label, badge) in items {
                        if nav_item(ui, p, label, self.page == page, badge).clicked() {
                            self.go(page);
                        }
                    }
                });

                // Unten: Status und Hilfe.
                ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                    ui.horizontal(|ui| {
                        ui.add_space(8.0);
                        if self.busy.is_active() {
                            ui.spinner();
                            ui.label(RichText::new(self.t("Befehl läuft …", "Running …")).color(p.text_muted));
                        } else if self.remote_session.is_some() {
                            dot(ui, p.warning);
                            ui.label(RichText::new(self.t("Ferngesteuert", "Remote-controlled")).color(p.text_muted));
                        } else {
                            dot(ui, p.success);
                            ui.label(RichText::new(self.t("Bereit", "Ready")).color(p.text_muted));
                        }
                    });
                    ui.add_space(10.0);
                    let (line, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 1.0), egui::Sense::hover());
                    ui.painter()
                        .rect_filled(line.shrink2(egui::vec2(10.0, 0.0)), 0.0, p.border);
                    ui.add_space(10.0);
                    if nav_item(ui, p, self.t("Hilfe", "Help"), self.page == Page::Help, None).clicked() {
                        self.go(Page::Help);
                    }
                });
            });
    }

    // ------------------------------------------------------------------
    // Kopfzeile: großer Seitentitel links, Suche und Design-Umschalter rechts
    // ------------------------------------------------------------------

    fn header(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let (title, subtitle) = self.page.title(self);
        let search_hint = self.t("Pakete suchen …", "Search packages …");
        let theme_hint = if self.dark_mode {
            self.t("Helles Design", "Light theme")
        } else {
            self.t("Dunkles Design", "Dark theme")
        };
        let update_text = self.update_info.as_ref().map(|info| {
            pick(
                self.language,
                format!("Version {} verfügbar", info.version),
                format!("Version {} available", info.version),
            )
        });

        let mut quick_search = false;
        let mut toggle_theme = false;
        let mut open_update = false;

        // Rechts ist fester Platz für Suche + Design-Knopf reserviert. Titel,
        // Update-Hinweis und Untertitel bleiben links davon und brechen um,
        // statt unter die Suche zu laufen.
        let search_w = 260.0;
        let right_w = search_w + 44.0 + 32.0;
        let left_w = (ui.available_width() - right_w).max(200.0);

        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(
                egui::vec2(left_w, 0.0),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.set_width(left_w);
                    ui.spacing_mut().item_spacing.y = 4.0;
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(title).font(semibold(36.0)).color(p.text));
                        if let Some(text) = update_text {
                            ui.add_space(6.0);
                            if pill(ui, p.accent, text)
                                .interact(egui::Sense::click())
                                .on_hover_cursor(egui::CursorIcon::PointingHand)
                                .clicked()
                            {
                                open_update = true;
                            }
                        }
                    });
                    ui.add(egui::Label::new(RichText::new(subtitle).size(17.0).color(p.text_muted)).wrap());
                },
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                ui.add_space(2.0);
                if theme_toggle(ui, p, self.dark_mode).on_hover_text(theme_hint).clicked() {
                    toggle_theme = true;
                }
                ui.add_space(4.0);
                if text_field(ui, &mut self.header_search, search_hint, search_w) {
                    quick_search = true;
                }
            });
        });

        if toggle_theme {
            self.set_theme(!self.dark_mode);
        }
        if quick_search && !self.header_search.trim().is_empty() {
            self.search_query = self.header_search.trim().to_string();
            self.go_packages(PackagesTab::Search);
            self.run_search();
        }
        if open_update {
            self.show_update = true;
            self.go(Page::Overview);
        }
    }
}

/// Runder Knopf für Hell/Dunkel. Gemalt (Mond bzw. Sonne), damit keine
/// Icon-Schrift nötig ist.
fn theme_toggle(ui: &mut egui::Ui, p: &Palette, dark: bool) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(44.0, 44.0), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let painter = ui.painter();
        // Deckende Fläche, damit der Mond-Ausschnitt exakt passt.
        let base = if p.dark {
            Color32::from_rgb(48, 46, 92)
        } else {
            Color32::WHITE
        };
        let fill = if response.hovered() {
            theme::mix(base, p.accent, 0.14)
        } else {
            base
        };
        let stroke = if p.dark {
            p.card_stroke
        } else {
            with_alpha(p.accent, 45)
        };
        painter.circle(rect.center(), 22.0, fill, Stroke::new(1.0_f32, stroke));
        let c = rect.center();
        if dark {
            // Sonne: Kreis mit acht kurzen Strahlen.
            painter.circle_stroke(c, 5.0, Stroke::new(1.8_f32, p.text));
            for i in 0..8 {
                let a = i as f32 * std::f32::consts::FRAC_PI_4;
                let dir = egui::vec2(a.cos(), a.sin());
                painter.line_segment([c + dir * 8.5, c + dir * 11.0], Stroke::new(1.8_f32, p.text));
            }
        } else {
            // Mond: gefüllter Kreis, aus dem ein versetzter Kreis in
            // Knopffarbe einen Teil "ausschneidet".
            painter.circle_filled(c + egui::vec2(-1.0, 1.0), 8.0, p.text);
            painter.circle_filled(c + egui::vec2(3.5, -3.0), 7.0, fill);
        }
    }
    response.on_hover_cursor(egui::CursorIcon::PointingHand)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: egui::Vec2 = egui::vec2(1360.0, 880.0);

    fn frame(app: &mut WingetApp, ctx: &egui::Context, events: Vec<egui::Event>) -> Vec<egui::epaint::ClippedShape> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, SIZE)),
            events,
            ..Default::default()
        };
        ctx.run(input, |ctx| app.show(ctx)).shapes
    }

    /// Mitte des ersten gezeichneten Textes mit genau diesem Inhalt.
    fn find_text(shapes: &[egui::epaint::ClippedShape], text: &str) -> Option<egui::Pos2> {
        fn visit(shape: &egui::Shape, text: &str) -> Option<egui::Pos2> {
            match shape {
                egui::Shape::Text(t) if t.galley.text() == text => Some(t.visual_bounding_rect().center()),
                egui::Shape::Vec(list) => list.iter().find_map(|s| visit(s, text)),
                _ => None,
            }
        }
        shapes.iter().find_map(|s| visit(&s.shape, text))
    }

    fn click(app: &mut WingetApp, ctx: &egui::Context, text: &str) {
        let shapes = frame(app, ctx, vec![]);
        let pos = find_text(&shapes, text).unwrap_or_else(|| panic!("\"{text}\" ist nicht zu sehen"));
        frame(app, ctx, vec![egui::Event::PointerMoved(pos)]);
        for pressed in [true, false] {
            let event = egui::Event::PointerButton {
                pos,
                button: egui::PointerButton::Primary,
                pressed,
                modifiers: Default::default(),
            };
            frame(app, ctx, vec![event]);
        }
    }

    #[test]
    fn controlled_pc_stays_usable_and_can_disconnect() {
        let ctx = egui::Context::default();
        theme::install_fonts(&ctx);
        let mut app = WingetApp::default();
        app.remote_session = Some(crate::app::RemoteSession {
            controller: "HAUPT-PC".into(),
            ip: "10.0.0.1".parse().unwrap(),
            current: None,
            ending: false,
        });
        frame(&mut app, &ctx, vec![]);

        click(&mut app, &ctx, "Einstellungen");
        assert!(app.page == Page::Settings, "Seiten sind nicht mehr gesperrt");
        click(&mut app, &ctx, "Trennen");
        assert!(app.remote_session.as_ref().unwrap().ending);
    }

    #[test]
    fn access_request_can_be_denied_but_not_by_a_stray_click() {
        let ctx = egui::Context::default();
        theme::install_fonts(&ctx);
        let mut app = WingetApp::default();
        app.access_request = Some(crate::app::AccessRequest {
            id: 1,
            controller: "HAUPT-PC".into(),
            ip: "10.0.0.1".parse().unwrap(),
            fingerprint: "ab".repeat(32),
            since: std::time::Instant::now(),
        });
        frame(&mut app, &ctx, vec![]);
        click(&mut app, &ctx, "Immer erlauben");
        assert!(app.access_request.is_some(), "Knöpfe sind zuerst gesperrt");
        app.access_request.as_mut().unwrap().since -= Duration::from_secs(2);
        click(&mut app, &ctx, "Immer erlauben");
        assert!(app.access_request.is_none());
        assert!(app.trusted.list().is_empty(), "Anfrage war schon erledigt - nichts merken");
    }
}
