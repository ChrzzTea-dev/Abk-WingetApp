# Changelog

## 0.6.0 - 2026-11-03
- Sicherheit: Die gesamte Fernsteuerung läuft jetzt verschlüsselt (TLS 1.3). Niemand im Netzwerk kann mehr mitlesen, welche Programme installiert werden, oder Befehle unterwegs verändern - auch die Netzwerk-Suche ist verschlüsselt.
- Jeder Ziel-PC hat ein eigenes Sicherheits-Zertifikat (privater Schlüssel per Windows-DPAPI geschützt). Der Haupt-PC merkt sich dessen Fingerabdruck beim ersten Verbinden und warnt mit "⚠ Zertifikat geändert", falls sich ein anderes Gerät als dieser PC ausgibt - mit Knopf "Zertifikat neu vertrauen" für den Fall einer Neuinstallation.
- Gegenseitige Anmeldung mit Channel Binding: Auch der Ziel-PC muss beweisen, dass er den Code kennt, und der Nachweis ist an das Zertifikat gebunden. Ein Angreifer dazwischen kann eine Anmeldung weder weiterreichen noch einen falschen Ziel-PC vortäuschen.
- Neue Verbindungscodes sind länger (20 statt 16 Zeichen, 80 Bit). Bestehende Codes bleiben gültig. Eigene Passwörter (WINGET_AGENT_PASSWORD) brauchen mindestens 12 Zeichen.
- Der Verbindungscode ist im Hauptfenster standardmäßig verborgen ("👁 Anzeigen"); Kopieren funktioniert weiterhin.
- Zusätzliche globale Sperre: Nach 30 Fehlversuchen in 10 Minuten (egal von welchen IP-Adressen) ist die Anmeldung 5 Minuten für alle gesperrt.
- Gespeicherte Codes werden mit zusätzlichem App-Schlüssel (DPAPI-Entropie) verschlüsselt; ältere Dateien werden automatisch umgestellt.
- Wichtig: 0.6.0 ist nicht mit älteren Versionen kompatibel - bitte auf ALLEN PCs aktualisieren. Ältere Versionen werden in der Liste als "ältere App-Version" angezeigt.

## 0.5.4 - 2026-10-27
- Neuer Name: "Abk-WingetApp" in der Titelleiste und oben im Fenster.
- Fester Verbindungscode pro PC: Der Code wird beim ersten Start einmal erzeugt und verschlüsselt gespeichert (Windows-DPAPI) - er bleibt nach jedem Neustart gleich. Nur "🎲 Neu erzeugen" ändert ihn.
- Direkt wieder verbinden: Der Haupt-PC merkt sich nach der ersten erfolgreichen Verbindung den Code jedes PCs (ebenfalls verschlüsselt). In "Bereits verbunden" und in der Netzwerk-Liste reicht dann ein Klick auf "🔑 Direkt verbinden" - ohne Code-Eingabe. Stimmt ein gespeicherter Code nicht mehr (Ziel-PC hat "Neu erzeugen" gedrückt), wird er verworfen und die App sagt, dass der neue Code einmal einzugeben ist.
- Updates ohne Mausklick am Ziel-PC: Neuer Punkt "🛡 Mit Adminrechten automatisch starten" (Burgermenü bzw. Hinweis oben im Fenster). Er trägt die App einmalig in die Windows-Aufgabenplanung ein (eine UAC-Bestätigung). Danach startet sie bei jeder Anmeldung mit Administratorrechten, und Updates wie Visual C++ oder .NET laufen ohne Windows-Abfrage durch. Zusätzlich fragt winget selbst nie mehr nach (--disable-interactivity).
- Kästchen über der Update-Liste (Remote und lokal): ein Klick hakt alle Updates an, ein weiterer Klick alle wieder ab; bei teilweiser Auswahl zeigt es einen Strich.

## 0.5.3 - 2026-10-25
- Verbindungscode statt Passwort-Einrichtung: Jede WingetApp erzeugt beim Start automatisch einen zufälligen Code (SHA-256, z. B. 3FA9-27BC-91D4-E0A1) und zeigt ihn oben in der Mitte an - mit Knöpfen zum Kopieren und Neu-Erzeugen. Auf dem Haupt-PC reicht es, den Code einzugeben (Groß-/Kleinschreibung und Bindestriche sind egal). setx und Umgebungsvariable sind nicht mehr nötig; WINGET_AGENT_PASSWORD bleibt als optionales festes Passwort. Das Test-Passwort wurde entfernt.
- Neue Liste "Bereits verbunden" im Remote-Fenster: Gerätename, IPv4- und MAC-Adresse, wann zuletzt verbunden und ob der PC gerade im Netzwerk gefunden wird - mit Verbinden- und Entfernen-Knopf. Die Liste bleibt nach einem Neustart erhalten (Codes werden nicht gespeichert).
- Fehler behoben: Die Hilfe nannte die falsche Umgebungsvariable WINGETAPP_PASSWORD.

## 0.5.2 - 2026-10-20
- Fehler behoben: Updates wie "Microsoft Visual C++ v14 Redistributable" (Microsoft.VCRedist.2015+.x64/x86) und "Microsoft Windows Desktop Runtime" (Microsoft.DotNet.DesktopRuntime.10) schlugen fehl bzw. wurden mit "Ungültige Paket-ID" abgelehnt. Ursache: Bei langen Namen/Ids steht in der winget-Tabelle nur EIN Leerzeichen zwischen den Spalten, dadurch wurden Name+Id bzw. Id+Version zusammengeklebt. Die Tabellen werden jetzt exakt an den Spaltenpositionen der Kopfzeile geschnitten (auch mit chinesischen/japanischen Namen, ARP-Einträgen und mehreren Tabellen in einer Ausgabe).
- Remote: Eine unbrauchbare Paket-Id kippt nicht mehr den ganzen Update-Auftrag - betroffene Einträge werden übersprungen und gemeldet, der Rest wird installiert.
- Remote: Installieren und Deinstallieren melden jetzt immer ein Ergebnis (vorher passierte bei einzelnen Apps sichtbar nichts).
- Fehlercodes im Klartext: Jedes fehlgeschlagene Update/Installieren/Deinstallieren zeigt den Code (z. B. 0x8A150014) mit Erklärung, auch in der Zusammenfassung "Nicht aktualisiert". Neustart-Codes (3010, 0x8A150109) zählen als Erfolg.
- Hinweis bei fehlenden Administratorrechten auf dem Ziel-PC: Ohne sie brauchen systemweite Updates (Visual C++, .NET) dort eine UAC-Bestätigung. Der Haupt-PC zeigt die Warnung beim Verbinden an.

## 0.5.1 - 2026-10-20
- Fernzugriff nur mit eigenem Passwort: Im Release-Build startet der Agent nur, wenn die Umgebungsvariable WINGETAPP_PASSWORD gesetzt ist. Das Test-Passwort gibt es nur noch im Debug-Build und wird dort in der Statusleiste deutlich markiert.
- Text-Export/-Import arbeitet mit winget-Ids statt Namen. Import installiert exakt (-e), überspringt Kommentarzeilen mit # und meldet, welche Pakete nicht installiert werden konnten.
- Tabellen von winget werden sprachunabhängig gelesen (die Kopfzeile wird an der Trennlinie erkannt, nicht mehr am Wort "Name"/"Id").
- Aufgeräumt: gemeinsame Hilfsfunktion für stdout+stderr und ein einziger Status (Busy) statt vieler einzelner Flags. Dabei behoben: Nach einem JSON-Import blieb die Import-Anzeige hängen.
- Sprache: Hilfe, alle Fenster, Statusleiste, Fernzugriffs-Meldungen und Terminal-Meldungen gibt es jetzt auch auf Englisch (Burgermenü -> Darstellung). Der Versionsverlauf bleibt deutsch.

## 0.5.0 - 2026-10-19
- Netzwerk-Suche zurück: Beim Start sucht die App automatisch alle PCs im eigenen Netzwerk, auf denen die WingetApp läuft, und zeigt Gerätename, IPv4- und MAC-Adresse sowie Version an - Verbinden mit einem Klick.
- Kein separater Agent mehr nötig: Jede geöffnete WingetApp ist gleichzeitig Ziel und Steuerzentrale. Die Suche funktioniert ohne Passwort, Befehle nur nach Anmeldung.
- Ferngesteuerte Befehle werden im Klartext angezeigt (z. B. "Git.Git INSTALLIEREN"). PCs, die gerade ferngesteuert werden, sind markiert.
- App-Name und Version stehen in Titelleiste und Kopfzeile. Neues Protokoll (v3): ältere App-Versionen erscheinen als "andere App-Version".

## 0.4.0 - 2026-10-18
- Fernzugriff startet automatisch mit der App - auf dem Ziel-PC muss nur noch die WingetApp geöffnet sein (kein --agent in der Konsole mehr nötig). Abschaltbar im Burgermenü.
- Wird ein PC ferngesteuert, zeigt er ein Hinweis-Banner mit dem Namen des Haupt-PCs und sperrt alle Befehle, bis die Verbindung getrennt wird. Verbinden und Trennen erscheinen im Terminal.
- Remote-Fenster komplett neu: größer, mit den Reitern "Updates auswählen", "Paket installieren" (Suche mit automatischen Vorschlägen vom Ziel-PC) und "Paket deinstallieren" (filterbare Liste).
- Die Ausgabe im Remote-Fenster sagt jetzt genau, welche Programme aktualisiert, installiert oder entfernt wurden - mit verständlichen Fehlertexten.
- Neues Design für die ganze App: Kopfleiste, einheitliche Buttons mit Symbolen, farbiges Terminal, Statusleiste mit Fernzugriffs-Anzeige.
- Fehler behoben: Bei mehreren lokalen Updates galt der Befehl schon nach dem ersten Paket als fertig; Spinner-Zeichen von winget landeten im Terminal; winget-Aufrufe öffneten Konsolenfenster bzw. konnten auf einem neuen PC an der Quellen-Zustimmung hängen bleiben.

## 0.3.4 - 2026-10-14
- App umbenannt in "Abk-WingetApp"; die Version steht jetzt im Fenstertitel und im Kopf.
- Neuer Knopf "PCs im Netzwerk suchen" im Remote-Fenster: findet alle PCs im gleichen Netzwerk, auf denen die App läuft, und zeigt Gerätename, IPv4- und MAC-Adresse an - per Klick direkt verbinden.
- Der Ziel-PC zeigt in der Agent-Konsole jetzt an, welcher Haupt-PC verbunden ist und welchen Befehl er gerade ausführt.

## 0.3.3 - 2026-10-12
- Fehler behoben: Remote-Verbindungen brachen nach ca. 10 Sekunden mit "os error 10060" ab. Die Verbindung bleibt jetzt dauerhaft bestehen (Keep-Alive alle 20 Sekunden).
- Neuer Button "Updates auswählen" im Remote-Fenster: zeigt die verfügbaren Updates des Ziel-PCs als Liste mit Häkchen an und installiert die ausgewählten direkt dort.
- Der Agent gibt eine tote Verbindung nach 2 Minuten ohne Lebenszeichen frei, damit man sich danach sofort wieder verbinden kann.

## 0.3.2 - 2026-10-12
- Remote-Verbindung im lokalen Netzwerk vereinfacht: Der Agent zeigt beim Start die IP-Adresse an, die man auf dem anderen PC eintragen muss.
- Im Remote-Fenster reicht jetzt die IP-Adresse - der Port 47800 wird automatisch ergänzt. Das Feld startet leer statt mit 127.0.0.1; der Knopf "Dieser PC" setzt die lokale Adresse zum Testen.
- Der Agent zeigt den PowerShell-Befehl zum Freigeben des Ports in der Windows-Firewall an.

## 0.3.1 - 2026-10-02
- Neuer lila Button "Remote" unter den winget-Befehlen auf der Startseite, der das Remote-Fenster öffnet.
- Verbindung zu anderen PCs im Netzwerk: Agent mit --agent starten, im Remote-Fenster die IP-Adresse eintragen. Zum Testen gilt das Test-Passwort, solange WINGETAPP_PASSWORD nicht gesetzt ist.

## 0.3.0 - 2026-10-01
- Grundlage für die Fernsteuerung anderer PCs: JSON-Protokoll mit fester Befehls-Whitelist (keine freien Shell-Befehle).
- Neuer Agent-Modus (winget-app --agent), der die Befehle auf dem Ziel-PC ausführt und die Ausgabe live zurückstreamt. Vorerst nur lokal erreichbar.
- Neues Fenster "Remote " im Burgermenü zum Verbinden mit dem Agent.

## 0.2.0 - 2026-09-14
- Paket suchen, installieren, deinstallieren und Details anzeigen haben jetzt jeweils ein eigenes Fenster mit Eingabefeld.
- Paket installieren zeigt passende Vorschläge während der Eingabe und einen Fortschrittsbalken während der Installation.
- Paket deinstallieren zeigt unter dem Eingabefeld eine filterbare Liste aller installierten Pakete zur direkten Auswahl.
- "Updates auswählen" zeigt jetzt einen festen Hinweis "Keine Updates verfügbar", wenn nichts zu aktualisieren ist.
- "Alle Updates installieren" zeigt weiterhin die vollständige Liste (alle vorausgewählt) und installiert erst nach einer einmaligen Bestätigung.
- Quellen auflisten wurde ins Burgermenü verschoben, Einstellungen öffnen komplett entfernt.
- Quellen aktualisieren zeigt jetzt ein eigenes Fenster mit Live-Ausgabe und Fortschrittsanzeige.
- Paketliste exportieren/importieren öffnen ein eigenes Fenster zur Auswahl von Pfad und Dateiformat (natives winget-JSON oder einfache Textliste).
- Burgermenü enthält jetzt Darstellungs-Einstellungen (Schriftgröße, Akzentfarbe, Sprache) für die gesamte GUI.
- Terminal leeren fragt vor dem Löschen erst um Bestätigung.
- Die Winget-Befehle rechts sind alphabetisch sortiert. Das Installieren-Fenster sucht Pakete jetzt über die eingerichteten winget-Quellen online und zeigt die Treffer alphabetisch mit Scrollbereich an.

## 0.1.0 - 2026-09-11
- Verlaufs-/Timeline-Ansicht arbeitet jetzt mit einer im Code gepflegten Versionsliste statt mit dem lokalen Git-Verlauf.

