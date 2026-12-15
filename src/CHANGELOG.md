# Changelog

<!--
Format: Jede Änderung ist eine Zeile "- Deutscher Text". Darunter (eingerückt)
optional "  EN: English text" - das ist die englische Fassung für die
Versionshistorie in der App. Fehlt die EN-Zeile, wird der deutsche Text gezeigt.
-->

## 0.8.1 - 2026-12-15
- Versionshistorie: 0.6.1, 0.6.2 und 0.6.3 haben jetzt richtige Beschreibungen und stehen nicht mehr als "noch nicht installiert" da.
  EN: Version history: 0.6.1, 0.6.2 and 0.6.3 now have proper descriptions and are no longer shown as "not installed yet".
- Der Link "Herunterladen" neben den Versionen ist weg. Gibt es eine neuere Version, zeigt sie wie bisher das Dashboard.
  EN: The "Download" link next to the versions is gone. If there is a newer version, the dashboard still shows it.

## 0.8.0 - 2026-12-15
- Wichtig: Diese Version muss auf allen PCs installiert sein, die sich verbinden sollen. Mit älteren Versionen klappt die Verbindung nicht mehr.
  EN: Important: this version must be installed on all PCs that should connect. Connections to older versions no longer work.
- Verbindungsanfrage: Möchte sich ein neuer PC verbinden, muss am Ziel-PC jemand "Einmal erlauben" oder "Immer erlauben" drücken. Der Verbindungscode allein reicht nicht mehr. Das gilt einmalig auch für PCs, die bisher schon verbunden waren.
  EN: Connection request: if a new PC wants to connect, someone at the target PC has to press "Allow once" or "Always allow". The connection code alone is no longer enough. This also applies once to PCs that were connected before.
- Der steuernde PC weist sich mit einem eigenen Sicherheits-Zertifikat aus. Dauerhaft erlaubte PCs stehen unter Remote -> Dieser PC und lassen sich dort jederzeit entziehen.
  EN: The controlling PC identifies itself with its own security certificate. Always allowed PCs are listed under Remote -> This PC and can be revoked there at any time.
- Chat zwischen verbundenen PCs, auch während einer laufenden Installation. Nachrichten sind verschlüsselt und werden nicht gespeichert.
  EN: Chat between connected PCs, even while an installation is running. Messages are encrypted and not saved.
- Verbindungen bleiben auch bei minimiertem Fenster bestehen.
  EN: Connections stay alive even when the window is minimized.
- Eine Verbindungsanfrage holt das Fenster nach vorn, auch wenn es minimiert ist. Bei Chat-Nachrichten blinkt das Symbol in der Taskleiste.
  EN: A connection request brings the window to the front, even if it is minimized. Chat messages make the taskbar icon flash.
- Behoben: Rote Schaltflächen sind im dunklen Design jetzt gut lesbar, und lange Meldungen überdecken in der eingeklappten Konsole nichts mehr.
  EN: Fixed: red buttons are now easy to read in the dark theme, and long messages no longer cover anything in the collapsed console.

## 0.7.1 - 2026-12-14
- Neue Liste "Meine PCs" unter Remote: PCs selbst benennen, als Favorit markieren (Stern) und als wichtig oder nicht so wichtig einordnen. Favoriten und wichtige PCs stehen oben.
  EN: New "My PCs" list under Remote: name PCs yourself, mark favorites (star) and rank them as important or less important. Favorites and important PCs are shown at the top.
- Der ferngesteuerte PC wird nicht mehr gesperrt: Eine Hinweisleiste zeigt, wer verbunden ist und was gerade läuft, und trennt mit einem Klick.
  EN: The controlled PC is no longer locked: a note at the top shows who is connected and what is running, and disconnects with one click.
- Installieren, Aktualisieren und Deinstallieren laufen auf einem PC immer nacheinander, auch wenn gleichzeitig hier und ferngesteuert etwas gestartet wird.
  EN: Installing, updating and uninstalling always run one after another on a PC, even if started locally and remotely at the same time.
- Einstellungen bleiben nach einem Neustart erhalten: Design, Akzentfarbe, Sprache, Hintergrund, Konsole - und ob der Fernzugriff erlaubt ist. Vorher war er nach jedem Start wieder eingeschaltet.
  EN: Settings are kept after a restart: theme, accent color, language, background, console - and whether remote access is allowed. Previously it was switched on again at every start.
- Behoben: "Fernzugriff ausschalten" beendet eine bestehende Verbindung jetzt sofort (vorher konnte sie bis zu zwei Minuten weiterbestehen).
  EN: Fixed: switching off remote access now ends an existing connection immediately (previously it could linger for up to two minutes).

## 0.7.0 - 2026-12-08
- Komplett neues Design im "Liquid Glass"-Stil: Farbverlauf im Hintergrund, Glas-Karten, Schrift "Inter", helles und dunkles Design per Knopf oben rechts.
  EN: Completely new "liquid glass" design: gradient background, glass cards, the "Inter" font, light and dark theme via the button at the top right.
- Neuer ruhiger Standard-Hintergrund ohne Muster und ohne Bewegung; der Wasser-Hintergrund im Aero-Stil lässt sich unter Einstellungen -> Darstellung -> Hintergrund auswählen.
  EN: New calm standard background without patterns or motion; the Aero-style water background can be chosen under Settings -> Appearance -> Background.
- "Frutiger Aero"-Look: Himmel, türkises Wasser mit bewegtem Lichtnetz (abschaltbar unter Einstellungen -> Bewegtes Wasser), Glas-Kacheln mit Lichtbrechung, Akzentfarben Aqua und Limette.
  EN: "Frutiger Aero" look: sky, turquoise water with moving caustic light (can be turned off under Settings -> Moving water), glass tiles with refraction, aqua and lime accent colors.
- Seiten statt Fenster: Dashboard, Pakete, Updates, Versionshistorie, Remote, Einstellungen und Hilfe in der linken Seitenleiste.
  EN: Pages instead of windows: Dashboard, Packages, Updates, Version history, Remote, Settings and Help in the left sidebar.
- Neues Dashboard mit installierten Paketen, verfügbaren Updates und Remote-Geräten (werden beim Start automatisch gezählt), Schnellaktionen, letzten Aktivitäten und Systemstatus.
  EN: New dashboard with installed packages, available updates and remote devices (counted automatically at startup), quick actions, recent activity and system status.
- Aktivitätskonsole mit Uhrzeit für jede Zeile; lässt sich einklappen.
  EN: Activity console with a timestamp on every line; can be collapsed.
- Paketlisten (Export/Import) und Quellen entfernt, Schriftgröße fest auf 18, Akzentfarbe aus fünf abgestimmten Farben wählbar.
  EN: Removed package lists (export/import) and sources, font size fixed at 18, accent color chosen from five matching colors.
- Neues App-Icon in der Seitenleiste und im Fensterrahmen.
  EN: New app icon in the sidebar and the window frame.
- Der Programmcode ist auf mehrere Dateien aufgeteilt (vorher eine große main.rs).
  EN: The source code is split into several files (previously one large main.rs).

## 0.6.3 - 2026-12-01
- Die Versionshistorie wird automatisch ergänzt: Neue Versionen von GitHub erscheinen von selbst im Zeitstrahl.
  EN: The version history is extended automatically: new versions from GitHub appear in the timeline by themselves.
- Die Beschreibungen der Versionen stehen jetzt in einer eigenen Datei statt im Programmcode.
  EN: The version descriptions are now kept in a separate file instead of in the program code.

## 0.6.2 - 2026-11-30
- Versionen werden übersichtlicher dargestellt: Eine Grafik zeigt alle Versionen, ein Klick zeigt die Änderungen.
  EN: Versions are shown more clearly: a graphic shows all versions, and a click shows what changed.
- Die App prüft beim Start, ob es auf GitHub eine neuere Version gibt, und weist darauf hin.
  EN: At startup, the app checks whether a newer version is available on GitHub and tells you about it.

## 0.6.1 - 2026-11-09
- Testversion, um das Veröffentlichen über GitHub auszuprobieren. Keine neuen Funktionen.
  EN: Test version to try out publishing through GitHub. No new features.

## 0.6.0 - 2026-11-03
- Sicherheit: Die gesamte Fernsteuerung läuft jetzt verschlüsselt (TLS 1.3). Niemand im Netzwerk kann mehr mitlesen, welche Programme installiert werden, oder Befehle unterwegs verändern - auch die Netzwerk-Suche ist verschlüsselt.
  EN: Security: all remote control now runs encrypted (TLS 1.3). Nobody on the network can see which programs are installed or alter commands in transit - network discovery is encrypted too.
- Jeder Ziel-PC hat ein eigenes Sicherheits-Zertifikat (privater Schlüssel per Windows-DPAPI geschützt). Der Haupt-PC merkt sich dessen Fingerabdruck beim ersten Verbinden und warnt mit "⚠ Zertifikat geändert", falls sich ein anderes Gerät als dieser PC ausgibt - mit Knopf "Zertifikat neu vertrauen" für den Fall einer Neuinstallation.
  EN: Every target PC has its own security certificate (private key protected by Windows DPAPI). The main PC remembers its fingerprint on first connect and warns with "⚠ Certificate changed" if another device pretends to be this PC - with a "Trust certificate again" button for reinstalls.
- Gegenseitige Anmeldung mit Channel Binding: Auch der Ziel-PC muss beweisen, dass er den Code kennt, und der Nachweis ist an das Zertifikat gebunden. Ein Angreifer dazwischen kann eine Anmeldung weder weiterreichen noch einen falschen Ziel-PC vortäuschen.
  EN: Mutual authentication with channel binding: the target PC must also prove it knows the code, and the proof is bound to the certificate. An attacker in between can neither relay a login nor impersonate a target PC.
- Neue Verbindungscodes sind länger (20 statt 16 Zeichen, 80 Bit). Bestehende Codes bleiben gültig. Eigene Passwörter (WINGET_AGENT_PASSWORD) brauchen mindestens 12 Zeichen.
  EN: New connection codes are longer (20 instead of 16 characters, 80 bits). Existing codes stay valid. Custom passwords (WINGET_AGENT_PASSWORD) need at least 12 characters.
- Der Verbindungscode ist im Hauptfenster standardmäßig verborgen ("👁 Anzeigen"); Kopieren funktioniert weiterhin.
  EN: The connection code is hidden in the main window by default ("👁 Show"); copying still works.
- Zusätzliche globale Sperre: Nach 30 Fehlversuchen in 10 Minuten (egal von welchen IP-Adressen) ist die Anmeldung 5 Minuten für alle gesperrt.
  EN: Additional global lockout: after 30 failed attempts within 10 minutes (from any IP addresses), logins are blocked for everyone for 5 minutes.
- Gespeicherte Codes werden mit zusätzlichem App-Schlüssel (DPAPI-Entropie) verschlüsselt; ältere Dateien werden automatisch umgestellt.
  EN: Saved codes are encrypted with an additional app key (DPAPI entropy); older files are converted automatically.
- Wichtig: 0.6.0 ist nicht mit älteren Versionen kompatibel - bitte auf ALLEN PCs aktualisieren. Ältere Versionen werden in der Liste als "ältere App-Version" angezeigt.
  EN: Important: 0.6.0 is not compatible with older versions - please update ALL PCs. Older versions are shown in the list as "older app version".

## 0.5.4 - 2026-10-27
- Neuer Name: "Abk-WingetApp" in der Titelleiste und oben im Fenster.
  EN: New name: "Abk-WingetApp" in the title bar and at the top of the window.
- Fester Verbindungscode pro PC: Der Code wird beim ersten Start einmal erzeugt und verschlüsselt gespeichert (Windows-DPAPI) - er bleibt nach jedem Neustart gleich. Nur "🎲 Neu erzeugen" ändert ihn.
  EN: Fixed connection code per PC: the code is generated once on first start and stored encrypted (Windows DPAPI) - it stays the same after every restart. Only "🎲 New code" changes it.
- Direkt wieder verbinden: Der Haupt-PC merkt sich nach der ersten erfolgreichen Verbindung den Code jedes PCs (ebenfalls verschlüsselt). In "Bereits verbunden" und in der Netzwerk-Liste reicht dann ein Klick auf "🔑 Direkt verbinden" - ohne Code-Eingabe. Stimmt ein gespeicherter Code nicht mehr (Ziel-PC hat "Neu erzeugen" gedrückt), wird er verworfen und die App sagt, dass der neue Code einmal einzugeben ist.
  EN: Reconnect directly: after the first successful connection the main PC remembers each PC's code (also encrypted). In "Previously connected" and in the network list one click on "🔑 Connect directly" is enough - no code entry. If a saved code no longer matches (the target PC pressed "New code"), it is discarded and the app asks you to enter the new code once.
- Updates ohne Mausklick am Ziel-PC: Neuer Punkt "🛡 Mit Adminrechten automatisch starten" (Burgermenü bzw. Hinweis oben im Fenster). Er trägt die App einmalig in die Windows-Aufgabenplanung ein (eine UAC-Bestätigung). Danach startet sie bei jeder Anmeldung mit Administratorrechten, und Updates wie Visual C++ oder .NET laufen ohne Windows-Abfrage durch. Zusätzlich fragt winget selbst nie mehr nach (--disable-interactivity).
  EN: Updates without a click on the target PC: new item "🛡 Start automatically with admin rights" (burger menu or note at the top of the window). It adds the app to the Windows Task Scheduler once (one UAC confirmation). After that it starts with administrator rights at every sign-in, and updates such as Visual C++ or .NET run without a Windows prompt. In addition, winget itself never asks again (--disable-interactivity).
- Kästchen über der Update-Liste (Remote und lokal): ein Klick hakt alle Updates an, ein weiterer Klick alle wieder ab; bei teilweiser Auswahl zeigt es einen Strich.
  EN: Checkbox above the update list (remote and local): one click ticks all updates, another click unticks them all; with a partial selection it shows a dash.

## 0.5.3 - 2026-10-25
- Verbindungscode statt Passwort-Einrichtung: Jede WingetApp erzeugt beim Start automatisch einen zufälligen Code (SHA-256, z. B. 3FA9-27BC-91D4-E0A1) und zeigt ihn oben in der Mitte an - mit Knöpfen zum Kopieren und Neu-Erzeugen. Auf dem Haupt-PC reicht es, den Code einzugeben (Groß-/Kleinschreibung und Bindestriche sind egal). setx und Umgebungsvariable sind nicht mehr nötig; WINGET_AGENT_PASSWORD bleibt als optionales festes Passwort. Das Test-Passwort wurde entfernt.
  EN: Connection code instead of password setup: every WingetApp automatically generates a random code at startup (SHA-256, e.g. 3FA9-27BC-91D4-E0A1) and shows it at the top center - with buttons to copy and regenerate it. On the main PC you just enter the code (case and dashes don't matter). setx and the environment variable are no longer needed; WINGET_AGENT_PASSWORD remains as an optional fixed password. The test password was removed.
- Neue Liste "Bereits verbunden" im Remote-Fenster: Gerätename, IPv4- und MAC-Adresse, wann zuletzt verbunden und ob der PC gerade im Netzwerk gefunden wird - mit Verbinden- und Entfernen-Knopf. Die Liste bleibt nach einem Neustart erhalten (Codes werden nicht gespeichert).
  EN: New "Previously connected" list in the remote window: device name, IPv4 and MAC address, when it was last connected and whether the PC is currently found on the network - with connect and remove buttons. The list is kept after a restart (codes are not saved).
- Fehler behoben: Die Hilfe nannte die falsche Umgebungsvariable WINGETAPP_PASSWORD.
  EN: Fixed: the help named the wrong environment variable WINGETAPP_PASSWORD.

## 0.5.2 - 2026-10-20
- Fehler behoben: Updates wie "Microsoft Visual C++ v14 Redistributable" (Microsoft.VCRedist.2015+.x64/x86) und "Microsoft Windows Desktop Runtime" (Microsoft.DotNet.DesktopRuntime.10) schlugen fehl bzw. wurden mit "Ungültige Paket-ID" abgelehnt. Ursache: Bei langen Namen/Ids steht in der winget-Tabelle nur EIN Leerzeichen zwischen den Spalten, dadurch wurden Name+Id bzw. Id+Version zusammengeklebt. Die Tabellen werden jetzt exakt an den Spaltenpositionen der Kopfzeile geschnitten (auch mit chinesischen/japanischen Namen, ARP-Einträgen und mehreren Tabellen in einer Ausgabe).
  EN: Fixed: updates such as "Microsoft Visual C++ v14 Redistributable" (Microsoft.VCRedist.2015+.x64/x86) and "Microsoft Windows Desktop Runtime" (Microsoft.DotNet.DesktopRuntime.10) failed or were rejected with "Invalid package ID". Cause: with long names/IDs the winget table has only ONE space between columns, so name+ID or ID+version were glued together. Tables are now cut exactly at the column positions of the header (also with Chinese/Japanese names, ARP entries and several tables in one output).
- Remote: Eine unbrauchbare Paket-Id kippt nicht mehr den ganzen Update-Auftrag - betroffene Einträge werden übersprungen und gemeldet, der Rest wird installiert.
  EN: Remote: one unusable package ID no longer breaks the whole update job - affected entries are skipped and reported, the rest is installed.
- Remote: Installieren und Deinstallieren melden jetzt immer ein Ergebnis (vorher passierte bei einzelnen Apps sichtbar nichts).
  EN: Remote: install and uninstall now always report a result (previously nothing visible happened for some apps).
- Fehlercodes im Klartext: Jedes fehlgeschlagene Update/Installieren/Deinstallieren zeigt den Code (z. B. 0x8A150014) mit Erklärung, auch in der Zusammenfassung "Nicht aktualisiert". Neustart-Codes (3010, 0x8A150109) zählen als Erfolg.
  EN: Error codes in plain language: every failed update/install/uninstall shows the code (e.g. 0x8A150014) with an explanation, also in the "Not updated" summary. Restart codes (3010, 0x8A150109) count as success.
- Hinweis bei fehlenden Administratorrechten auf dem Ziel-PC: Ohne sie brauchen systemweite Updates (Visual C++, .NET) dort eine UAC-Bestätigung. Der Haupt-PC zeigt die Warnung beim Verbinden an.
  EN: Note about missing administrator rights on the target PC: without them, system-wide updates (Visual C++, .NET) need a UAC confirmation there. The main PC shows the warning when connecting.

## 0.5.1 - 2026-10-20
- Fernzugriff nur mit eigenem Passwort: Im Release-Build startet der Agent nur, wenn die Umgebungsvariable WINGETAPP_PASSWORD gesetzt ist. Das Test-Passwort gibt es nur noch im Debug-Build und wird dort in der Statusleiste deutlich markiert.
  EN: Remote access only with your own password: in the release build the agent only starts if the environment variable WINGETAPP_PASSWORD is set. The test password only exists in the debug build and is clearly marked in the status bar there.
- Text-Export/-Import arbeitet mit winget-Ids statt Namen. Import installiert exakt (-e), überspringt Kommentarzeilen mit # und meldet, welche Pakete nicht installiert werden konnten.
  EN: Text export/import works with winget IDs instead of names. Import installs exactly (-e), skips comment lines starting with # and reports which packages could not be installed.
- Tabellen von winget werden sprachunabhängig gelesen (die Kopfzeile wird an der Trennlinie erkannt, nicht mehr am Wort "Name"/"Id").
  EN: winget tables are read independently of the language (the header is detected by the separator line, no longer by the word "Name"/"Id").
- Aufgeräumt: gemeinsame Hilfsfunktion für stdout+stderr und ein einziger Status (Busy) statt vieler einzelner Flags. Dabei behoben: Nach einem JSON-Import blieb die Import-Anzeige hängen.
  EN: Cleanup: a shared helper for stdout+stderr and a single state (Busy) instead of many separate flags. Fixed along the way: the import display got stuck after a JSON import.
- Sprache: Hilfe, alle Fenster, Statusleiste, Fernzugriffs-Meldungen und Terminal-Meldungen gibt es jetzt auch auf Englisch (Burgermenü -> Darstellung). Der Versionsverlauf bleibt deutsch.
  EN: Language: help, all windows, the status bar, remote access messages and terminal messages are now also available in English (burger menu -> Appearance). The version history stayed German at the time.

## 0.5.0 - 2026-10-19
- Netzwerk-Suche zurück: Beim Start sucht die App automatisch alle PCs im eigenen Netzwerk, auf denen die WingetApp läuft, und zeigt Gerätename, IPv4- und MAC-Adresse sowie Version an - Verbinden mit einem Klick.
  EN: Network discovery is back: at startup the app automatically finds all PCs on your network running WingetApp and shows device name, IPv4 and MAC address and version - connect with one click.
- Kein separater Agent mehr nötig: Jede geöffnete WingetApp ist gleichzeitig Ziel und Steuerzentrale. Die Suche funktioniert ohne Passwort, Befehle nur nach Anmeldung.
  EN: No separate agent needed anymore: every open WingetApp is both target and control center. Discovery works without a password, commands only after logging in.
- Ferngesteuerte Befehle werden im Klartext angezeigt (z. B. "Git.Git INSTALLIEREN"). PCs, die gerade ferngesteuert werden, sind markiert.
  EN: Remote commands are shown in plain language (e.g. "Git.Git INSTALL"). PCs that are currently being controlled are marked.
- App-Name und Version stehen in Titelleiste und Kopfzeile. Neues Protokoll (v3): ältere App-Versionen erscheinen als "andere App-Version".
  EN: App name and version are shown in the title bar and header. New protocol (v3): older app versions appear as "other app version".

## 0.4.0 - 2026-10-18
- Fernzugriff startet automatisch mit der App - auf dem Ziel-PC muss nur noch die WingetApp geöffnet sein (kein --agent in der Konsole mehr nötig). Abschaltbar im Burgermenü.
  EN: Remote access starts automatically with the app - on the target PC only WingetApp has to be open (no more --agent in the console). Can be switched off in the burger menu.
- Wird ein PC ferngesteuert, zeigt er ein Hinweis-Banner mit dem Namen des Haupt-PCs und sperrt alle Befehle, bis die Verbindung getrennt wird. Verbinden und Trennen erscheinen im Terminal.
  EN: When a PC is being controlled, it shows a banner with the main PC's name and locks all commands until the connection is closed. Connecting and disconnecting appear in the terminal.
- Remote-Fenster komplett neu: größer, mit den Reitern "Updates auswählen", "Paket installieren" (Suche mit automatischen Vorschlägen vom Ziel-PC) und "Paket deinstallieren" (filterbare Liste).
  EN: Remote window completely redone: larger, with the tabs "Select updates", "Install package" (search with automatic suggestions from the target PC) and "Uninstall package" (filterable list).
- Die Ausgabe im Remote-Fenster sagt jetzt genau, welche Programme aktualisiert, installiert oder entfernt wurden - mit verständlichen Fehlertexten.
  EN: The output in the remote window now says exactly which programs were updated, installed or removed - with understandable error messages.
- Neues Design für die ganze App: Kopfleiste, einheitliche Buttons mit Symbolen, farbiges Terminal, Statusleiste mit Fernzugriffs-Anzeige.
  EN: New design for the whole app: header bar, uniform buttons with symbols, colored terminal, status bar with remote access indicator.
- Fehler behoben: Bei mehreren lokalen Updates galt der Befehl schon nach dem ersten Paket als fertig; Spinner-Zeichen von winget landeten im Terminal; winget-Aufrufe öffneten Konsolenfenster bzw. konnten auf einem neuen PC an der Quellen-Zustimmung hängen bleiben.
  EN: Fixed: with several local updates the command counted as finished after the first package; winget spinner characters ended up in the terminal; winget calls opened console windows or could hang on the source agreement on a new PC.

## 0.3.4 - 2026-10-14
- App umbenannt in "Abk-WingetApp"; die Version steht jetzt im Fenstertitel und im Kopf.
  EN: App renamed to "Abk-WingetApp"; the version is now shown in the window title and the header.
- Neuer Knopf "PCs im Netzwerk suchen" im Remote-Fenster: findet alle PCs im gleichen Netzwerk, auf denen die App läuft, und zeigt Gerätename, IPv4- und MAC-Adresse an - per Klick direkt verbinden.
  EN: New "Find PCs on the network" button in the remote window: finds all PCs on the same network running the app and shows device name, IPv4 and MAC address - connect directly with a click.
- Der Ziel-PC zeigt in der Agent-Konsole jetzt an, welcher Haupt-PC verbunden ist und welchen Befehl er gerade ausführt.
  EN: The target PC now shows in the agent console which main PC is connected and which command it is currently running.

## 0.3.3 - 2026-10-12
- Fehler behoben: Remote-Verbindungen brachen nach ca. 10 Sekunden mit "os error 10060" ab. Die Verbindung bleibt jetzt dauerhaft bestehen (Keep-Alive alle 20 Sekunden).
  EN: Fixed: remote connections dropped after about 10 seconds with "os error 10060". The connection now stays open permanently (keep-alive every 20 seconds).
- Neuer Button "Updates auswählen" im Remote-Fenster: zeigt die verfügbaren Updates des Ziel-PCs als Liste mit Häkchen an und installiert die ausgewählten direkt dort.
  EN: New "Select updates" button in the remote window: shows the target PC's available updates as a list with checkboxes and installs the selected ones directly there.
- Der Agent gibt eine tote Verbindung nach 2 Minuten ohne Lebenszeichen frei, damit man sich danach sofort wieder verbinden kann.
  EN: The agent releases a dead connection after 2 minutes without a sign of life, so you can reconnect right away.

## 0.3.2 - 2026-10-12
- Remote-Verbindung im lokalen Netzwerk vereinfacht: Der Agent zeigt beim Start die IP-Adresse an, die man auf dem anderen PC eintragen muss.
  EN: Simplified remote connection on the local network: at startup the agent shows the IP address you need to enter on the other PC.
- Im Remote-Fenster reicht jetzt die IP-Adresse - der Port 47800 wird automatisch ergänzt. Das Feld startet leer statt mit 127.0.0.1; der Knopf "Dieser PC" setzt die lokale Adresse zum Testen.
  EN: In the remote window the IP address is now enough - port 47800 is added automatically. The field starts empty instead of 127.0.0.1; the "This PC" button fills in the local address for testing.
- Der Agent zeigt den PowerShell-Befehl zum Freigeben des Ports in der Windows-Firewall an.
  EN: The agent shows the PowerShell command for opening the port in the Windows firewall.

## 0.3.1 - 2026-10-02
- Neuer lila Button "Remote" unter den winget-Befehlen auf der Startseite, der das Remote-Fenster öffnet.
  EN: New purple "Remote" button below the winget commands on the start page, which opens the remote window.
- Verbindung zu anderen PCs im Netzwerk: Agent mit --agent starten, im Remote-Fenster die IP-Adresse eintragen. Zum Testen gilt das Test-Passwort, solange WINGETAPP_PASSWORD nicht gesetzt ist.
  EN: Connection to other PCs on the network: start the agent with --agent and enter the IP address in the remote window. For testing, the test password applies as long as WINGETAPP_PASSWORD is not set.

## 0.3.0 - 2026-10-01
- Grundlage für die Fernsteuerung anderer PCs: JSON-Protokoll mit fester Befehls-Whitelist (keine freien Shell-Befehle).
  EN: Foundation for controlling other PCs: JSON protocol with a fixed command whitelist (no arbitrary shell commands).
- Neuer Agent-Modus (winget-app --agent), der die Befehle auf dem Ziel-PC ausführt und die Ausgabe live zurückstreamt. Vorerst nur lokal erreichbar.
  EN: New agent mode (winget-app --agent) that runs the commands on the target PC and streams the output back live. Only reachable locally for now.
- Neues Fenster "Remote " im Burgermenü zum Verbinden mit dem Agent.
  EN: New "Remote" window in the burger menu for connecting to the agent.

## 0.2.0 - 2026-09-14
- Paket suchen, installieren, deinstallieren und Details anzeigen haben jetzt jeweils ein eigenes Fenster mit Eingabefeld.
  EN: Search, install, uninstall and show package details now each have their own window with an input field.
- Paket installieren zeigt passende Vorschläge während der Eingabe und einen Fortschrittsbalken während der Installation.
  EN: Install package shows matching suggestions while typing and a progress bar during installation.
- Paket deinstallieren zeigt unter dem Eingabefeld eine filterbare Liste aller installierten Pakete zur direkten Auswahl.
  EN: Uninstall package shows a filterable list of all installed packages below the input field for direct selection.
- "Updates auswählen" zeigt jetzt einen festen Hinweis "Keine Updates verfügbar", wenn nichts zu aktualisieren ist.
  EN: "Select updates" now shows a fixed note "No updates available" when there is nothing to update.
- "Alle Updates installieren" zeigt weiterhin die vollständige Liste (alle vorausgewählt) und installiert erst nach einer einmaligen Bestätigung.
  EN: "Install all updates" still shows the complete list (all preselected) and only installs after a single confirmation.
- Quellen auflisten wurde ins Burgermenü verschoben, Einstellungen öffnen komplett entfernt.
  EN: List sources was moved to the burger menu, open settings was removed completely.
- Quellen aktualisieren zeigt jetzt ein eigenes Fenster mit Live-Ausgabe und Fortschrittsanzeige.
  EN: Update sources now shows its own window with live output and a progress indicator.
- Paketliste exportieren/importieren öffnen ein eigenes Fenster zur Auswahl von Pfad und Dateiformat (natives winget-JSON oder einfache Textliste).
  EN: Export/import package list open their own window for choosing path and file format (native winget JSON or a simple text list).
- Burgermenü enthält jetzt Darstellungs-Einstellungen (Schriftgröße, Akzentfarbe, Sprache) für die gesamte GUI.
  EN: The burger menu now contains appearance settings (font size, accent color, language) for the whole GUI.
- Terminal leeren fragt vor dem Löschen erst um Bestätigung.
  EN: Clear terminal now asks for confirmation before deleting.
- Die Winget-Befehle rechts sind alphabetisch sortiert. Das Installieren-Fenster sucht Pakete jetzt über die eingerichteten winget-Quellen online und zeigt die Treffer alphabetisch mit Scrollbereich an.
  EN: The winget commands on the right are sorted alphabetically. The install window now searches packages online via the configured winget sources and shows the results alphabetically in a scrollable area.

## 0.1.0 - 2026-09-11
- Verlaufs-/Timeline-Ansicht arbeitet jetzt mit einer im Code gepflegten Versionsliste statt mit dem lokalen Git-Verlauf.
  EN: The history/timeline view now uses a version list maintained in the code instead of the local Git history.
