# Image SBOM Catalog

Ein öffentlicher, wiederverwendbarer Katalog von CycloneDX-1.7-JSON-Software-Stücklisten (SBOMs) für öffentliche Container-Images.

## Ziel

Der Katalog soll Image-SBOMs eindeutig einem Image zuordnen: über Registry, Repository, den Digest des plattformspezifischen Manifests und die Plattform. So können Projekte vorhandene SBOMs wiederverwenden, statt sie für dasselbe Image erneut zu erzeugen.

Ein öffentlicher Scanner soll künftig Aufträge entgegennehmen und fehlende SBOMs erstellen. Bei Multi-Arch-Images ist zusätzlich eine SBOM für ARM64 vorgesehen, sofern diese Plattform verfügbar ist.

Die SBOMs sollen auch in privaten Kundenprojekten genutzt werden können, um daraus SBOMs für private Deployments zusammenzustellen. Kundenspezifische Deployment-SBOMs und Secrets gehören nicht in dieses öffentliche Repository.

## Status

Ein lokaler Scanner-Kern kann eine einzelne Image-SBOM erzeugen und prüfen.
Ein Issue-Workflow für isolierte Testläufe liegt ebenfalls vor; er veröffentlicht
noch nichts und ist keine produktive Auftragsverarbeitung. Ein lokal erzeugtes
Ergebnis ist **kein** Katalogeintrag und kein erfolgreicher öffentlicher Auftrag.

## Lokaler Scan-Kern

Voraussetzungen sind Python 3.9 oder neuer, [Syft](https://github.com/anchore/syft)
und die [CycloneDX CLI](https://github.com/CycloneDX/cyclonedx-cli). Der Kern
wurde mit Syft 1.57.2 und CycloneDX CLI 0.33.1 geprüft. Syft wird ausdrücklich
mit `cyclonedx-json@1.7` aufgerufen; andere deklarierte Versionen werden
abgelehnt und das Ergebnis gegen das CycloneDX-1.7-Schema validiert. Ein Import
in die konkrete Dependency-Track-Instanz wurde noch nicht getestet.

```sh
python3 scanner/scan.py \
  --registry docker.io \
  --repository library/redis \
  --manifest-digest "$MANIFEST_DIGEST" \
  --platform linux/amd64 \
  --output /tmp/redis.cdx.json
```

`MANIFEST_DIGEST` muss ein vollständiger, plattformspezifischer SHA-256-Manifest-Digest
in Kleinbuchstaben sein; Tags und Index-Digests sind keine Scan-Eingabe. Es
werden ausschließlich `docker.io`, kanonische Repository-Namen mit Namespace
sowie `linux/amd64` und `linux/arm64` akzeptiert. `config/image-allowlist.json`
enthält die expliziten Freigaben; Namespace-Freigaben gelten nur für den jeweils
exakten Namespace. Die Datei ist vertrauenswürdige Konfiguration und darf nicht
durch Auftraggeber geändert werden können.

Für OCI-Deskriptoren und Image-Configs werden fehlende bzw. leere Varianten
sowie die Basisvarianten `amd64/v1` und `arm64/v8` auf die jeweiligen Zielwerte
abgebildet. Für ARM64 werden auch die gleichbedeutenden Schreibweisen `8` und
`v8.0` berücksichtigt, entsprechend der
[containerd-Plattformnormalisierung](https://github.com/containerd/platforms/blob/main/database.go).
Andere Varianten und nicht leere OS-Versions- oder Feature-Angaben
lassen sich im vereinbarten Schlüssel nicht abbilden und werden abgelehnt.
Bei einem Index mit mehreren ARM64-Varianten wird ausschließlich eine eindeutig
geeignete Basisvariante gewählt; gibt es nur nicht abbildbare ARM64-Varianten,
wird ein Fehler statt „nicht vorhanden“ gemeldet.

Syft liest direkt aus der Registry und verwendet ein frisches HOME ohne
Registry-Zugangsdaten. Vor der lokalen Ausgabe prüft der Kern den
Manifest-Digest, den daran gebundenen Config-Digest, Betriebssystem und
Architektur, die Image-Identität in beiden Scanner-Ausgaben sowie das
CycloneDX-JSON-Schema mit der CLI. Die geprüfte Plattform wird als
`image-sbom-catalog:platform`-Property der SBOM-Komponente hinzugefügt.
Erst danach wird die Ausgabedatei atomar
ersetzt. Das bedeutet weder, dass der Scan hermetisch ist, noch dass die
lokale Datei im öffentlichen Katalog veröffentlicht wurde.

Tests: `python3 -m unittest discover -s tests -v`.

Die Composite Action in `action.yml` führt diesen Einzel-Scan ebenfalls aus.
Syft und die CycloneDX CLI müssen vorher vertrauenswürdig installiert werden.
Ihr Output `sbom-path` zeigt ausschließlich auf eine temporäre lokale Datei;
die Action veröffentlicht keinen Katalogeintrag. Fehlgeschlagene Scans werden
nach einer und zwei Minuten erneut versucht; nach drei Fehlschlägen schlägt die
Action sichtbar fehl. Eine abgebrochene Action setzt diese Versuche nicht fort.

## Issue-Aufträge

Ein Issue soll künftig direkt den Scan auslösen; die separate Auftraggeber-App
benötigt dafür kein `contents: write`. Als verbindliche Schnittstelle akzeptiert
`python3 -m scanner.request` auf stdin ausschließlich ein JSON-Objekt mit
`registry`, `repository`, `manifest-digest`, `platform` und optional
`index-digest`. Alle Werte sind Strings. Zusätzliche oder doppelte Felder,
Tags und nicht freigegebene Repositories werden abgewiesen. Das Programm
gibt nur den validierten Auftrag aus. Diese Validierung ist vor der
Veröffentlichung eines Issues erforderlich: Ein öffentliches Issue zeigt
seinen Inhalt bereits vor einer serverseitigen Prüfung. Es darf keine
Kundenidentitäten, PR-Bezüge, Tags oder Secrets enthalten.

Für den späteren Workflow kann `python3 -m scanner.issue` ein
`issues.opened`-Ereignis anhand der konfigurierten numerischen
`SCANNER_REQUESTER_BOT_ID` prüfen. Ohne korrekt konfigurierte Bot-ID oder bei
anderem Sender/Autor wird es abgelehnt. Die Prüfung nach Erstellung ersetzt
nicht die notwendige Prüfung vor dem öffentlichen POST.

Der Index-Kern kann aus einem per Digest fixierten Docker-Hub-Index ein
zusätzliches ARM64-Manifest ermitteln. Er prüft den Index-Digest und die
Zugehörigkeit des angefragten Manifests; mehrere unterschiedliche ARM64-
Kandidaten gelten als mehrdeutig und werden nicht automatisch ausgewählt.
Der Kern startet derzeit selbst keinen Scan und verwaltet keinen Status.
`scanner.plan.plan_requests` kann validierte Aufträge deterministisch planen:
Identische Image-/Manifest-/Plattform-Scans teilen sich einen Schlüssel,
unterschiedliche Index-Digests bleiben eigenständige Zusatzaufgaben. Dieser
Plan allein speichert keinen Zustand und dedupliziert keine laufenden Jobs.
`scanner.state` enthält einen unabhängigen, nicht integrierten Prototyp für
Zustandsübergänge: Issue-Nummern, gemeinsame Scanidentitäten, getrennte
Indexauflösung und ARM-Scans, Wiederholungsfristen und Claim-Tokens. Er ist
kein abgestimmtes öffentliches Statusschema und speichert oder synchronisiert
nichts. Insbesondere erzwingen die Funktionen allein weder atomare
Compare-and-Swap-Updates noch Publisher-Fencing oder eine Veröffentlichung.

### Nicht publizierender Workflow

`.github/workflows/issue-scan-staging.yml` ist ein nicht privilegierter
Zwischenschritt für `issues.opened`: Der Trigger muss auf dem Default-Branch
vorliegen; die Repository-Variable `SCANNER_REQUESTER_BOT_ID` muss die
numerische Bot-User-ID der vertrauenswürdigen Auftraggeber-App enthalten.
Ein GitHub-App-Installationstoken kann den Workflow auslösen; Ereignisse durch
das `GITHUB_TOKEN` tun dies für `issues.opened` nicht.
[GitHub-Dokumentation](https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow)

Der Workflow validiert den unveränderten Ereignisinhalt und Bot-Identität,
scannt das primäre Manifest und prüft einen optionalen Index unabhängig davon;
ein geeignetes ARM64-Manifest wird in einem eigenen Job gescannt. Index- und
Scanfehler werden je zweimal nach 60 und 120 Sekunden wiederholt. Jeder Job
akzeptiert ausschließlich den ersten Run-Attempt, auch bei Wiederholung
einzelner Jobs. Abhängigkeiten und Binary-Digests sind festgelegt;
der Token erhält nur `contents: read`. Es werden weder Artefakte noch Status
veröffentlicht. Der abschließende Job schlägt **absichtlich fehl**, damit
dieser Zwischenstand nicht als abgeschlossener Auftrag erscheint.
Ein Job- oder Run-Rerun und dieser Workflow selbst bieten noch keine Recovery,
Warteschlange oder dauerhafte Deduplizierung. Nicht in Produktion verwenden.

## Noch offen

Produktiver Issue-Workflow, dauerhafte Veröffentlichung, Deduplizierung,
dauerhafte Wiederholungen nach Laufabbrüchen, Statusverwaltung und automatische zusätzliche ARM64-Scans sind
noch nicht implementiert. Diese Funktionen dürfen nicht aus einem erfolgreichen
lokalen Scan abgeleitet werden. Der Publisher muss getrennt vom Scanlauf
arbeiten und Ergebnisse an den vertrauenswürdigen Scanlauf binden.
Schutz von `main` und der Workflow-/Scanner-Konfiguration sowie der
Publisher-Schreibweg müssen vor einer produktiven Aktivierung eingerichtet
und überprüft werden. Ein zukünftiger Katalogschlüssel muss Registry,
Repository, vollständigen plattformbezogenen Manifest-Digest und Plattform
enthalten.

## Schutz und Veröffentlichung

Der separate Daten-Branch `catalog-data` ist beschlossen, aber noch nicht eingerichtet. Die Auftraggeber-App
erhält ausschließlich Issue-Rechte. Der Scan läuft auf einem getrennten,
frischen Runner ohne Schreibrechte, Publisher-Schlüssel oder Registry-Secrets.
Eingaben und Index werden erneut geprüft; weder Issue-Inhalt noch ein
Scan-Artefakt darf als Code oder Shell-Skript ausgeführt werden. Der
Publisher läuft getrennt und verwendet nur überprüfte Workflow-Versionen
und gepinnte Abhängigkeiten.

Für `main` sind ein durchgesetztes Branch-Ruleset, Änderungen über PR mit
verpflichtender Prüfung und Schutz für Workflow, Scanner, Allowlist und
Schutzkonfiguration vorzusehen. `main` erhält keinen Publisher-Bypass; für den
Daten-Branch ist eine eigene Regel mit einem separat vertrauenswürdigen
Publisher vorzusehen. `contents: write` bleibt repositoryweit, nicht auf den
Daten-Branch oder Ergebnisdateien beschränkt. Andere relevante Refs müssen
ebenfalls geschützt werden, und kein Workflow darf fremdsteuerbaren Code aus
dem Daten-Branch oder anderen schreibbaren Branches ausführen.
[GitHub-Rulesets und Bypass-Regeln](https://docs.github.com/en/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/available-rules-for-rulesets)
ersetzen keine Prüfung der tatsächlich wirksamen Regeln und Berechtigungen.

Für die vereinbarte Leseschnittstelle auf `catalog-data` erzeugt `scanner.catalog.sbom_path`
den Pfad `sboms/<registry>/<repository>/sha256-<vollständiger-digest>/<os>/<arch>.cdx.json`.
Der Helfer veröffentlicht nichts; das Statusschema bleibt offen.

Für die Übergabe wird ein einzelner vertrauenswürdiger Workflow mit getrennten
Jobs bevorzugt: Der Publisher bindet die per Job-Output erhaltene eindeutige
Artefakt-ID an den erwarteten Repository- und Run-Kontext, prüft die von
GitHub gelieferten Artefaktmetadaten und den SHA-256-Download-Digest mit
Fehler bei Abweichung. Er übernimmt die Image-Identität aus dem unabhängig
validierten Issue, nicht aus ausführbaren Artefaktinhalten, und prüft
Schema, Manifest-/Plattformbezug und feste Zielpfade erneut. Identität und
Zuordnung bei Wiederholungen eines Runs müssen vor Aktivierung verifiziert
werden: Der Publisher darf nur Attempt 1 annehmen; Recovery und manueller
Neustart erzeugen einen neuen Workflow-Run statt einzelne Jobs erneut
auszuführen. Der Recovery-Auslöser ist noch nicht implementiert.
`scanner.artifact` enthält einzelne Prüfungen für Run-, Producer-Job- und
Artefaktmetadaten sowie den Archiv-Digest, holt jedoch keine GitHub-Daten und
authentifiziert weder die Herkunft der API-Antworten noch den vertrauenswürdigen
Commit oder die Zuordnung einer Artefakt-ID zum Producer-Job. Die Jobprüfung
verlangt insbesondere denselben Run und Commit sowie einen erfolgreichen
Attempt 1. Eine Artefakt-ID oder ein
Digest allein beweist nicht die korrekte Erzeugung der SBOM. Der Scanprozess
und seine Abhängigkeiten bleiben Teil
der Vertrauensbasis. Optional überprüfte
[Artifact Attestations](https://docs.github.com/en/actions/concepts/security/artifact-attestations)
können die Herkunft zusätzlich belegen, beweisen aber keine inhaltliche
Korrektheit.
[GitHubs Job-API](https://docs.github.com/en/rest/actions/workflow-jobs)
enthält Run-ID, Attempt, Commit, Namen und Abschlussstatus; die
[Artefakt-API](https://docs.github.com/en/rest/actions/artifacts) weist das
Artefakt einem Run, aber keinem Producer-Job-Attempt zu. Die fehlende Bindung
muss daher aus einem vertrauenswürdigen Workflow-Kontext kommen; eine
nachträgliche Auswahl nur anhand des Artefaktnamens genügt nicht. Die
Jobauswahl verlangt eine vollständige, widerspruchsfreie Seitensammlung
und einen eindeutigen Namen; der vertrauenswürdige Workflow muss dessen
Eindeutigkeit garantieren.

`scanner.bundle` prüft als vorbereitender, nicht integrierter Baustein ein
größenbegrenztes ZIP mit genau `syft.json` und `bom.cdx.json`: Archiv-Digest,
JSON, Manifest-/Config-Digests, Image- und Plattformidentität sowie
CycloneDX-Schema. Es führt keinen Bundle-Inhalt aus und veröffentlicht nichts.
Das ZIP und sein erwarteter Digest müssen zuvor aus dem authentifizierten
Scan-Job gebunden sein; die Inhaltsprüfung ersetzt diesen Herkunftsnachweis
nicht. Validierung fremder Daten und etwaige Parser müssen vor der Vergabe von
Publisher-Schreibrechten isoliert werden.

Ein späterer dauerhafter Status muss Scan- und Index-Zusatzaufgaben getrennt
führen. Änderungen an Status und Ergebnissen benötigen atomare,
konflikterkennende Updates; ein Erfolg darf erst nach bestätigter dauerhafter
Veröffentlichung erscheinen. Wiederaufnahme benötigt persistierte Versuche
und Fälligkeiten sowie eine überwachte Wiederabstimmung offener Issues.
GitHub-Concurrency allein ist keine dauerhafte Warteschlange: wartende Läufe
können ersetzt oder bei begrenzter Queue verworfen werden.
Eine Recovery darf nicht ungeprüft den aktuellen Body eines zwischenzeitlich
editierten Issues als ursprünglichen Bot-Auftrag übernehmen: Der validierte
Ereignis-Snapshot muss dauerhaft und konfliktfrei gebunden werden; für
verlorene Eröffnungsereignisse ist der vertrauenswürdige Wiederherstellungsweg
ein neuer, von der Auftraggeber-App erneut validierter Issue-Auftrag. Der
aktuelle Body des alten Issues darf dafür nicht als Original dienen.
`scanner.recovery` kann einen authentifizierten aktuellen Issue gegen einen
bereits vorhandenen, unabhängig vertrauenswürdigen Snapshot und die aktuelle
Allowlist prüfen; ohne Snapshot liefert es `MissingOpeningSnapshot`, ohne den
aktuellen Body zu verwenden. Ein fehlender Snapshot allein beweist noch keinen
Ereignisverlust: Das Ereignis kann noch verarbeitet werden. Erneute Erstellung
und Deduplizierung benötigen deshalb eine zuverlässige Abstimmung mit dem
dauerhaften Zustand. Der Helfer ruft keine GitHub-API auf, erstellt kein Issue
und startet keine Wiederaufnahme.

## Lizenz

Dieses Projekt steht unter der MIT-Lizenz. Siehe [LICENSE](LICENSE).
