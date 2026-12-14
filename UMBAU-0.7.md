# UI-Overhaul 0.7 – was sich geändert hat

## Runde 2 (Feinschliff)
- Löschen: `src/ui/pages/lists.rs` und `src/ui/pages/sources.rs` (Paketlisten/Quellen entfernt).
- Neu: `assets/icon.png` (App-Icon für Seitenleiste und Fensterrahmen). Austauschen = Datei ersetzen.
- `src/history.rs` und `src/CHANGELOG.md` ersetzen: Jede Änderung kann eine Zeile `  EN: ...` haben.
- In `Cargo.toml` die Version auf `0.7.0` setzen (der Test `changelog_top_entry_matches_cargo_version`
  verlangt, dass der oberste CHANGELOG-Eintrag zur Cargo-Version passt).


## Einbauen
1. `src/main.rs` durch die neue Version ersetzen.
2. Alle anderen Dateien aus `src/` (inkl. Ordner `src/ui/`) dazukopieren.
3. Ordner `assets/fonts/` neben `Cargo.toml` legen (Schrift „Inter“, Lizenz OFL).
4. Unverändert bleiben: `agent.rs`, `protocol.rs`, `tls.rs`, `remote_ui.rs`, `history.rs`,
   `updater.rs`, `src/CHANGELOG.md`, `Cargo.toml` (keine neuen Abhängigkeiten).

## Neue Aufteilung von main.rs
| Datei | Inhalt |
|---|---|
| main.rs | Module, `main()`, Tests |
| app.rs | Zustand `WingetApp`, Agent-/Autostart-/Update-Ereignisse, Konsole + Aktivitäten |
| actions.rs | alle winget-Aktionen (Threads) |
| winget.rs / parse.rs | winget aufrufen, Tabellen lesen |
| autostart.rs | Start mit Adminrechten |
| i18n.rs / clock.rs / timeline.rs | Sprache, Uhrzeit, Versionsgrafik |
| theme.rs | Farben (hell/dunkel), Farbverlauf, Glas-Karten, Schrift |
| ui/mod.rs | Seitenleiste, Kopfzeile, Seitenwechsel |
| ui/console.rs | Aktivitätskonsole |
| ui/widgets.rs | Karten, Buttons, Pillen, Schalter … |
| ui/pages/*.rs | eine Datei pro Seite |

Alles, was früher in main.rs stand, ist weiter als `crate::...` erreichbar
(z. B. `crate::APP_NAME`, `crate::winget()`, `crate::select_all_checkbox`).

## Oberfläche
- Seiten statt Fenster: Dashboard, Pakete (Suchen, Installieren, Deinstallieren, Details),
  Updates, Versionshistorie, Remote, Einstellungen, Hilfe.
- Nur noch zwei Fenster: die Rückfrage „Konsole leeren?“ und das Remote-Fenster (remote_ui.rs).
- Dashboard: Kennzahlen, Schnellaktionen, Letzte Aktivitäten, Systemstatus.
- Aktivitätskonsole mit Uhrzeit, „Live“-Anzeige, ein-/ausklappbar.
- Hell/Dunkel über den runden Knopf oben rechts, Suche oben rechts springt nach Pakete → Suchen.
- Keine Emoji-Icons mehr in Buttons und Navigation.
- Entfernt: Burgermenü, Statusleiste, Liste `WINGET_COMMANDS` (Texte waren veraltet),
  ungenutzter Import `rustls::HandshakeType::NewSessionTicket`.
