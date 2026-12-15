//! Hilfe: erklärt die App und jede Seite.

use eframe::egui::{self, RichText};

use crate::app::WingetApp;
use crate::i18n::pick;
use crate::theme::{semibold, Palette};
use crate::ui::widgets::*;

impl WingetApp {
    pub(crate) fn page_help(&mut self, ui: &mut egui::Ui, p: &Palette) {
        let lang = self.language;

        card(ui, p, |ui| {
            card_title(ui, p, pick(lang, "Was macht diese App?", "What does this app do?"));
            help_text(
                ui,
                p,
                pick(
                    lang,
                    "Die Abk-WingetApp ist eine grafische Oberfläche für den Windows-Paketmanager winget. \
                     Statt Befehle in die Kommandozeile zu tippen, wählst du links einen Bereich und \
                     klickst auf die passende Aktion. Was winget dabei ausgibt, erscheint unten in \
                     der Aktivitätskonsole.",
                    "Abk-WingetApp is a graphical interface for the Windows package manager winget. \
                     Instead of typing commands on the command line, you pick an area on the left and \
                     click the matching action. Whatever winget prints appears in the activity console \
                     at the bottom.",
                ),
            );
        });
        ui.add_space(16.0);

        card(ui, p, |ui| {
            card_title(ui, p, pick(lang, "Die Bereiche", "The areas"));
            ui.add_space(4.0);
            let sections: [(&str, &str, &str, &str); 7] = [
                (
                    "Dashboard",
                    "Dashboard",
                    "Zeigt die Zahl der installierten Pakete, der verfügbaren Updates und der gefundenen Remote-Geräte, dazu Schnellaktionen, die letzten Aktivitäten (mit Erfolg oder Fehler) und den Systemstatus. Die Zahlen werden beim Start der App automatisch ermittelt und nach jeder Installation, Deinstallation und jedem Update neu gezählt.",
                    "Shows the number of installed packages, available updates and remote devices found, plus quick actions, recent activity (successful or failed) and the system status. The numbers are loaded automatically when the app starts and recounted after every install, uninstall and update.",
                ),
                (
                    "Updates",
                    "Updates",
                    "\"Nach Updates suchen\" ermittelt alle verfügbaren Aktualisierungen. In der Liste hakst du an, was aktualisiert werden soll; das Kästchen im Tabellenkopf wählt alle aus oder ab. Die Zahl neben \"Updates\" in der Seitenleiste zeigt, wie viele Updates gefunden wurden.",
                    "\"Check for updates\" finds all available updates. In the list you tick what should be updated; the box in the table header selects or deselects all. The number next to \"Updates\" in the sidebar shows how many updates were found.",
                ),
                (
                    "Pakete",
                    "Packages",
                    "Suchen: in den winget-Quellen stöbern (50 Treffer pro Seite). Installieren: online suchen, einen Vorschlag auswählen und installieren. Deinstallieren: alle installierten Pakete mit Filter, jedes lässt sich dort entfernen. Details: ausführliche Informationen zu einem Paket. Die Suche oben rechts springt direkt in \"Suchen\".",
                    "Search: browse the winget sources (50 results per page). Install: search online, pick a suggestion and install it. Uninstall: all installed packages with a filter; each one can be removed there. Details: detailed information about a package. The search field at the top right jumps straight to \"Search\".",
                ),
                (
                    "Remote",
                    "Remote",
                    "Gibt diesen PC frei oder steuert andere PCs im Netzwerk (Details weiter unten).",
                    "Shares this PC or controls other PCs on the network (details below).",
                ),
                (
                    "Versionshistorie",
                    "Version history",
                    "Alle bisherigen Versionen dieser App als Grafik. Ein Klick auf eine Version zeigt, was sich darin geändert hat.",
                    "All previous versions of this app as a graph. Click a version to see what changed in it.",
                ),
                (
                    "Einstellungen",
                    "Settings",
                    "Design (hell/dunkel, auch über den runden Knopf oben rechts), Akzentfarbe, Sprache, Hintergrund (ruhiger Standard oder Wasser im Aero-Stil, wahlweise bewegt), Vollbild, Start mit Adminrechten und der Testmodus mit Beispiel-Updates.",
                    "Theme (light/dark, also via the round button at the top right), accent color, language, background (calm standard or water in Aero style, optionally moving), fullscreen, start with admin rights and the demo mode with sample updates.",
                ),
                (
                    "Aktivitätskonsole",
                    "Activity console",
                    "Unten steht mit Uhrzeit alles, was winget ausgibt. \"Live\" bedeutet, dass gerade ein Befehl läuft. Die Konsole lässt sich in der Höhe ziehen, einklappen und (nach Rückfrage) leeren. Unten in der Seitenleiste steht, ob die App bereit ist.",
                    "Everything winget prints appears at the bottom, with the time. \"Live\" means a command is running. The console can be resized, collapsed and (after confirming) cleared. The bottom of the sidebar shows whether the app is ready.",
                ),
            ];
            for (de_title, en_title, de_text, en_text) in sections {
                ui.add_space(10.0);
                ui.label(
                    RichText::new(pick(lang, de_title, en_title))
                        .font(semibold(15.5))
                        .color(p.text),
                );
                help_text(ui, p, pick(lang, de_text, en_text));
            }
        });
        ui.add_space(16.0);

        card(ui, p, |ui| {
            card_title(ui, p, pick(lang, "Fernzugriff im Detail", "Remote access in detail"));
            help_text(
                ui,
                p,
                pick(
                    lang,
                    "Auf dem Ziel-PC muss nur die Abk-WingetApp geöffnet sein, der Fernzugriff startet \
                     automatisch. Jeder PC hat einen festen Verbindungscode (Seite \"Remote\"); er \
                     bleibt auch nach einem Neustart gleich. Auf deinem PC unter \"Remote\" -> \"Andere PCs steuern\" \
                     klicken, den PC aus der Liste wählen (oder die IP eintragen), beim ersten Mal den \
                     Code eingeben und verbinden. Am Ziel-PC fragt die App dann, ob sie diesen \
                     PC \"Einmal erlauben\" oder \"Immer erlauben\" soll. Danach merkt sie sich den Code verschlüsselt. \
                     Am Ziel-PC kann dabei normal weitergearbeitet und die Verbindung jederzeit \
                     getrennt werden. Unter \"Meine PCs\" lassen sich PCs benennen, als Favorit \
                     markieren und nach Wichtigkeit ordnen. Solange zwei PCs verbunden sind, können sie \
                     sich im Chat schreiben.",
                    "On the target PC, only Abk-WingetApp has to be open; remote access starts \
                     automatically. Every PC has a fixed connection code (\"Remote\" page); it \
                     stays the same after a restart. On your PC open \"Remote\" -> \"Control other PCs\", pick the \
                     PC from the list (or enter its IP), enter the code the first time and connect. \
                     The target PC then asks whether to \"Allow once\" or \"Always allow\" this PC. \
                     After that the app remembers the code (encrypted). The target PC can still \
                     be used normally and can disconnect at any time. Under \"My PCs\" you can name \
                     PCs, mark favorites and sort them by importance. Two connected PCs can write to each \
                     other in the chat.",
                ),
            );
            ui.add_space(8.0);
            help_text(
                ui,
                p,
                pick(
                    lang,
                    "Damit Updates am Ziel-PC ohne Mausklick laufen, dort einmalig \"Mit Adminrechten \
                     automatisch starten\" einrichten (Einstellungen oder Remote). Wer ein festes \
                     Passwort möchte, setzt die Umgebungsvariable WINGET_AGENT_PASSWORD (mindestens 12 \
                     Zeichen).",
                    "To let updates run on the target PC without any click, set up \"Start \
                     automatically with admin rights\" there once (Settings or Remote). If you \
                     prefer a fixed password, set the environment variable WINGET_AGENT_PASSWORD (at \
                     least 12 characters).",
                ),
            );
            ui.add_space(8.0);
            help_text(
                ui,
                p,
                pick(
                    lang,
                    "Sicherheit: Die Verbindung ist mit TLS 1.3 verschlüsselt. Der Code wird nie \
                     übertragen, beide PCs weisen sich gegenseitig nach, dass sie ihn kennen. Der Haupt-PC \
                     merkt sich das Zertifikat jedes Ziel-PCs (Fingerabdruck) und warnt, falls es sich \
                     ändert. Umgekehrt erkennt der Ziel-PC jeden Haupt-PC an dessen Zertifikat: Ein neuer PC \
                     muss dort bestätigt werden. \"Immer erlauben\" lässt sich unter Remote -> Dieser PC \
                     entziehen.",
                    "Security: the connection is encrypted with TLS 1.3. The code is never sent; both \
                     PCs prove to each other that they know it. The main PC remembers each target PC's \
                     certificate (fingerprint) and warns if it changes. In turn, the target PC recognizes each main \
                     PC by its certificate: a new PC has to be approved there. \"Always allow\" can be revoked \
                     under Remote -> This PC.",
                ),
            );
        });
    }
}

fn help_text(ui: &mut egui::Ui, p: &Palette, text: &str) {
    ui.label(RichText::new(text).color(p.text_muted));
}
